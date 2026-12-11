package backup

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
)

// recipientFile opens the exact certificate later handed to OpenSSL. The
// expected digest must come from an independently confirmed owner channel.
func recipientFile(path, expectedDigest string) (*os.File, *x509.Certificate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("recovery certificate unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 {
		f.Close()
		return nil, nil, fmt.Errorf("recovery certificate unavailable")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		f.Close()
		return nil, nil, fmt.Errorf("invalid recovery certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("invalid recovery certificate")
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 3072 || cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 || certificateDigest(cert) != expectedDigest {
		f.Close()
		return nil, nil, fmt.Errorf("recovery certificate mismatch")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, cert, nil
}

// EncryptCMS encrypts a synthetic archive with the pinned recovery certificate.
// The caller must subsequently sign the ciphertext before treating it as a
// backup. /usr/bin/openssl is the macOS system binary, not Homebrew.
func EncryptCMS(ctx context.Context, plaintext io.Reader, recipientPath, expectedDigest string, output io.Writer) (*x509.Certificate, error) {
	if plaintext == nil || output == nil {
		return nil, fmt.Errorf("backup stream unavailable")
	}
	certFile, cert, err := recipientFile(recipientPath, expectedDigest)
	if err != nil {
		return nil, err
	}
	defer certFile.Close()
	cmd := exec.CommandContext(ctx, "/usr/bin/openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER", "/dev/fd/3")
	cmd.Stdin = plaintext
	cmd.Stdout = output
	cmd.ExtraFiles = []*os.File{certFile}
	if err = cmd.Run(); err != nil {
		return nil, fmt.Errorf("backup encryption failed")
	}
	return cert, nil
}

// DecryptVerified authenticates the signed manifest and a private temporary
// ciphertext copy before invoking OpenSSL. The caller must write plaintext to
// a private temporary target and promote it only after successful decryption.
func DecryptVerified(ctx context.Context, ciphertext io.Reader, signed SignedManifest, recipientPath, recipientDigest, privateKeyPath string, signer *x509.Certificate, signerDigest, tempDir string, output io.Writer) error {
	return DecryptVerifiedForTenant(ctx, ciphertext, signed, recipientPath, recipientDigest, privateKeyPath, signer, signerDigest, tempDir, output, "garden.synthetic")
}

func DecryptVerifiedForTenant(ctx context.Context, ciphertext io.Reader, signed SignedManifest, recipientPath, recipientDigest, privateKeyPath string, signer *x509.Certificate, signerDigest, tempDir string, output io.Writer, tenant string) error {
	if ciphertext == nil || output == nil || signer == nil {
		return fmt.Errorf("recovery unavailable")
	}
	info, err := os.Lstat(tempDir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("private recovery directory unavailable")
	}
	certFile, recipient, err := recipientFile(recipientPath, recipientDigest)
	if err != nil {
		return err
	}
	defer certFile.Close()
	if err = verifyManifestForTenant(signed, recipient, signer, signerDigest, tenant); err != nil {
		return err
	}
	keyInfo, err := os.Lstat(privateKeyPath)
	if err != nil || !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm() != 0600 {
		return fmt.Errorf("recovery key unavailable")
	}
	keyFile, err := os.Open(privateKeyPath)
	if err != nil {
		return fmt.Errorf("recovery key unavailable")
	}
	defer keyFile.Close()
	tmp, err := os.CreateTemp(tempDir, "ciphertext-verified-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(ciphertext, signed.Manifest.CipherBytes+1))
	if err != nil || n != signed.Manifest.CipherBytes {
		return fmt.Errorf("backup ciphertext mismatch")
	}
	if _, err = tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = VerifyForTenant(tmp, signed, recipient, signer, signerDigest, tenant); err != nil {
		return err
	}
	if _, err = tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-recip", "/dev/fd/3", "-inkey", "/dev/fd/4")
	cmd.Stdin = tmp
	cmd.Stdout = output
	cmd.ExtraFiles = []*os.File{certFile, keyFile}
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("backup decryption failed")
	}
	return nil
}
