import http from "node:http";
for (const port of [1430, 1431])
  http
    .createServer((req, res) => {
      const page = new URL(req.url, `http://127.0.0.1:${port}`);
      if (page.pathname === "/download") {
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Disposition": 'attachment; filename="garden-fixture.txt"',
        });
        res.end("Explicit user-mediated download fixture.");
        return;
      }
      res.setHeader("Content-Type", "text/html");
      res.end(
        `<!doctype html><html lang="en"><title>Site ${port} ${page.pathname}</title><body><h1>Independent website ${port}</h1><a href="/next">Next page</a><a href="http://127.0.0.1:${port === 1430 ? 1431 : 1430}/popup" target="_blank">New tab</a><a href="/download">Download</a><form><label>Message <input name="message"></label><button>Submit</button></form><output id="result"></output><script>document.querySelector('form').onsubmit=e=>{e.preventDefault();document.querySelector('output').textContent=new FormData(e.target).get('message')};</script></body></html>`,
      );
    })
    .listen(port, "127.0.0.1", () =>
      console.log(`Website fixture listening on ${port}`),
    );
