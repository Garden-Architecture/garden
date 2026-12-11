#!/bin/sh
set -eu
# Separately labelled, synthetic-only persistent candidate. Never removes data.
state="$PWD/.garden-first"; command=${1:-}
if ! docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
 echo 'Docker is unavailable or access is denied; Garden state was not changed.' >&2
 exit 1
fi
if [ "$command" = provision ]; then
 if [ -e "$state" ]; then
  [ -f "$state/provisioned" ] && [ -f "$state/id" ] && [ -f "$state/database" ] || { echo 'Existing candidate is incomplete; refusing to overwrite.' >&2; exit 1; }
  id=$(cat "$state/id"); database=$(cat "$state/database")
  case "$id:$database" in *[!0-9a-f:]*|:|*:) echo 'Invalid candidate identity.' >&2; exit 1;; esac
  [ "$(docker inspect --format '{{ index .Config.Labels "garden.first.synthetic" }}' "$database" 2>/dev/null || true)" = "$id" ] || { echo 'Candidate identity mismatch; refusing action.' >&2; exit 1; }
  echo 'Synthetic candidate already provisioned; existing data retained.'; exit 0
 fi
 umask 077; mkdir "$state" "$state/bin" "$state/backups"
 id=$(openssl rand -hex 12); password=$(openssl rand -hex 24); printf '%s\n' "$id" > "$state/id"; printf '%s\n' "$password" > "$state/database-password"
 network="garden-first-$id"; docker network create --label "garden.first.synthetic=$id" "$network" >/dev/null
 docker volume create --label "garden.first.synthetic=$id" "$network" >/dev/null
 database=$(docker create --name "$network-db" --label "garden.first.synthetic=$id" --network "$network" --network-alias garden-first-db -e POSTGRES_USER=garden_first_admin -e "POSTGRES_PASSWORD=$password" -e POSTGRES_DB=garden_first_fixture -p 127.0.0.1::5432 -v "$network:/var/lib/postgresql/data" postgres:17)
 printf '%s\n' "$database" > "$state/database"; docker start "$database" >/dev/null
 attempt=0; until docker exec "$database" psql -v ON_ERROR_STOP=1 -U garden_first_admin -d garden_first_fixture -At -c 'SELECT 1' >/dev/null 2>&1; do attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || { echo 'Candidate database not ready; state retained.' >&2; exit 1; }; sleep 1; done
 port=$(docker port "$database" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] || exit 1
 go build -o "$state/bin/garden-first" ./cmd/garden-first
 GARDEN_FIRST_DSN="postgres://garden_first_admin:$password@127.0.0.1:$port/garden_first_fixture?sslmode=disable" "$state/bin/garden-first" provision
 printf '%s\n' "$id" > "$state/provisioned"
 echo 'Separate synthetic candidate provisioned. It is not approved for real Product data.'; exit 0
fi
[ -f "$state/provisioned" ] && [ -f "$state/id" ] && [ -f "$state/database" ] && [ -f "$state/database-password" ] || { echo 'Synthetic candidate not provisioned.' >&2; exit 1; }
id=$(cat "$state/id"); database=$(cat "$state/database"); password=$(cat "$state/database-password")
case "$id:$database:$password" in *[!0-9a-f:]*|:*|*::*|*:) echo 'Invalid candidate state.' >&2; exit 1;; esac
[ "$(cat "$state/provisioned")" = "$id" ] && [ "$(docker inspect --format '{{ index .Config.Labels "garden.first.synthetic" }}' "$database" 2>/dev/null || true)" = "$id" ] || { echo 'Candidate identity mismatch; refusing action.' >&2; exit 1; }
service=''; if [ -f "$state/product-service" ]; then service=$(cat "$state/product-service"); case "$service" in ''|*[!0-9a-f]*) exit 1;; esac; [ "$(docker inspect --format '{{ index .Config.Labels "garden.first.synthetic" }}' "$service" 2>/dev/null || true)" = "$id" ] || exit 1; fi
case "$command" in
 start)
  if [ "$(docker inspect --format '{{.State.Running}}' "$database")" != true ]; then docker start "$database" >/dev/null; fi
  attempt=0; until docker exec "$database" psql -v ON_ERROR_STOP=1 -U garden_first_admin -d garden_first_fixture -At -c 'SELECT 1' >/dev/null 2>&1; do attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || exit 1; sleep 1; done
  if [ -z "$service" ]; then
   arch=$(docker info --format '{{.Architecture}}'); case "$arch" in aarch64|arm64) goarch=arm64;; x86_64|amd64) goarch=amd64;; *) echo 'Unsupported architecture.' >&2; exit 1;; esac
   CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -o "$state/bin/garden-ledger-linux" ./cmd/garden-ledger
   public=$(cat "$state/issuer-public"); base="postgres://garden_first_admin:$password@garden-first-db:5432/garden_first_fixture?sslmode=disable"
   service=$(docker create --name "garden-first-$id-product" --label "garden.first.synthetic=$id" --network "garden-first-$id" -p 127.0.0.1::8080 --entrypoint /garden-ledger -e "GARDEN_TARGET_DSN=$base&search_path=first_product" -e "GARDEN_PEOPLE_DSN=$base&search_path=first_people" -e "GARDEN_DECISION_DSN=$base&search_path=first_decision" -e GARDEN_TENANT=first.synthetic -e GARDEN_LEDGER_ID=product -e GARDEN_ISSUER=first-synthetic-issuer -e GARDEN_AUDIENCE=garden-first-synthetic -e "GARDEN_AUTH_ED25519_PUBLIC_BASE64=$public" -e GARDEN_BIND=0.0.0.0:8080 -e GARDEN_CONTAINER_BIND=synthetic-loopback-published postgres:17)
   printf '%s\n' "$service" > "$state/product-service"; docker cp "$state/bin/garden-ledger-linux" "$service:/garden-ledger"
  fi
  if [ "$(docker inspect --format '{{.State.Running}}' "$service")" != true ]; then docker start "$service" >/dev/null; fi
  port=$(docker port "$service" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] || exit 1
  attempt=0; while :; do
   code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$port/v1/ledgers/product/node?id=readiness" || true)
   [ "$code" = 401 ] && break
   [ "$(docker inspect --format '{{.State.Running}}' "$service")" = true ] || { echo 'Candidate Product service failed; state retained.' >&2; exit 1; }
   attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || exit 1; sleep 1
  done
  echo 'Synthetic candidate started; not approved for real Product data.';;
 renew)
  [ "$(docker inspect --format '{{.State.Running}}' "$database")" = true ] || { echo 'Candidate database is not running.' >&2; exit 1; }
  port=$(docker port "$database" 5432/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] || exit 1
  go build -o "$state/bin/garden-first" ./cmd/garden-first
  GARDEN_FIRST_DSN="postgres://garden_first_admin:$password@127.0.0.1:$port/garden_first_fixture?sslmode=disable" "$state/bin/garden-first" renew;;
 status)
  db=$(docker inspect --format '{{.State.Running}}' "$database"); running=false
  if [ -n "$service" ]; then running=$(docker inspect --format '{{.State.Running}}' "$service"); fi
  echo "Synthetic candidate database: $db; Product service: $running; persistent volume retained.";;
 stop)
  if [ -n "$service" ] && [ "$(docker inspect --format '{{.State.Running}}' "$service")" = true ]; then docker stop "$service" >/dev/null; fi
  if [ "$(docker inspect --format '{{.State.Running}}' "$database")" = true ]; then docker stop "$database" >/dev/null; fi
  echo 'Synthetic candidate stopped; all data and volume retained.';;
 verify)
  [ -n "$service" ] && [ "$(docker inspect --format '{{.State.Running}}' "$service")" = true ] || { echo 'Candidate Product service is not running.' >&2; exit 1; }
  port=$(docker port "$service" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] || exit 1
  npm run build --prefix components/registry >/dev/null
  GARDEN_PRODUCT_API="http://127.0.0.1:$port" GARDEN_TENANT=first.synthetic GARDEN_PARTICIPANT_TOKEN="$(cat "$state/participant-token")" node components/registry/dist/domains/product/cli.js tree product:synthetic | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>{let v=JSON.parse(s);if(v.snapshot.productTree.product.id!=="product:synthetic" || v.position<1)process.exit(1)})'
  echo 'Authenticated synthetic Product read verified.';;
 interact)
  [ -n "$service" ] && [ "$(docker inspect --format '{{.State.Running}}' "$service")" = true ] || { echo 'Candidate Product service is not running.' >&2; exit 1; }
  port=$(docker port "$service" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] || exit 1
  npm run build --prefix components/registry >/dev/null
  GARDEN_PRODUCT_API="http://127.0.0.1:$port"; GARDEN_TENANT=first.synthetic; GARDEN_PARTICIPANT_TOKEN=$(cat "$state/participant-token"); export GARDEN_PRODUCT_API GARDEN_TENANT GARDEN_PARTICIPANT_TOKEN
  cli=components/registry/dist/domains/product/cli.js
  # Read existing scoped context before introducing a fresh synthetic item.
  node "$cli" tree product:synthetic | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>{const v=JSON.parse(s);if(v.snapshot.productTree.product.id!=="product:synthetic")process.exit(1)})'
  suffix=$(openssl rand -hex 12); item="work:session-$suffix"; link="link:session-$suffix"
  create=$(node -e 'const [id,link]=process.argv.slice(1);const meta={ledger_id:"product",schema_version:"1.0.0",resource_type:"work-item",data:{description:"Run a synthetic Product validator verification",snapshotMetadata:{increment:"F1",status:"planned"}}};process.stdout.write(JSON.stringify({intents:[{kind:"CreateNode",payload:{node_id:id,title:"Synthetic development session",meta}},{kind:"CreateLink",payload:{link_id:link,from_node_id:"job:synthetic",to_node_id:id,type:"contains"}}]}))' "$item" "$link")
  plan=$(printf '%s' "$create" | node "$cli" plan); plan_id=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).id))'); plan_hash=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).hash))')
  node "$cli" apply "$plan_id" "$plan_hash" standing:grant:synthetic-routine >/dev/null
  progress=$(node -e 'const id=process.argv[1];const meta={ledger_id:"product",schema_version:"1.0.0",resource_type:"work-item",data:{description:"Run a synthetic Product validator verification",snapshotMetadata:{increment:"F1",status:"in-progress"}}};process.stdout.write(JSON.stringify({intents:[{kind:"AmendNode",payload:{node_id:id,title:"Synthetic development session",meta}}]}))' "$item")
  plan=$(printf '%s' "$progress" | node "$cli" plan); plan_id=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).id))'); plan_hash=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).hash))')
  node "$cli" apply "$plan_id" "$plan_hash" standing:grant:synthetic-routine >/dev/null
  mkdir -p "$state/evidence"; evidence="$state/evidence/$suffix.log"; umask 077
  (set -C; go test -count=1 ./internal/productledger > "$evidence") || { echo 'Verification failed; evidence retained and completion not recorded.' >&2; exit 1; }
  revision=$(git rev-parse --verify HEAD); case "$revision" in *[!0-9a-f]*|'') echo 'Invalid repository revision.' >&2; exit 1;; esac
  evidence_url=$(node --input-type=module -e 'import {pathToFileURL} from "node:url";process.stdout.write(pathToFileURL(process.argv[1]).href)' "$evidence")
  evidence_sha=$(shasum -a 256 "$evidence" | awk '{print $1}'); evidence_size=$(wc -c < "$evidence" | tr -d ' ')
  complete=$(node -e 'const [id,rev,ev,suffix,digest,size]=process.argv.slice(1);const meta={ledger_id:"product",schema_version:"1.0.0",resource_type:"work-item",data:{description:"Run a synthetic Product validator verification",snapshotMetadata:{increment:"F1",status:"complete"}}};process.stdout.write(JSON.stringify({intents:[{kind:"AmendNode",payload:{node_id:id,title:"Synthetic development session",meta}},{kind:"CreateMaterial",payload:{material_id:"material:commit-"+suffix,node_id:id,content_ref:"urn:git:sha1:"+rev,meta:{title:"Existing repository HEAD",relationship:"evidence"}}},{kind:"CreateMaterial",payload:{material_id:"material:test-"+suffix,node_id:id,content_ref:ev,media_type:"text/plain",byte_size:Number(size),hash:"sha256:"+digest,meta:{title:"Uncached Product validator output",relationship:"evidence"}}}]}))' "$item" "$revision" "$evidence_url" "$suffix" "$evidence_sha" "$evidence_size")
  plan=$(printf '%s' "$complete" | node "$cli" plan); plan_id=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).id))'); plan_hash=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).hash))')
  node "$cli" apply "$plan_id" "$plan_hash" standing:grant:synthetic-routine >/dev/null
  node "$cli" history "$plan_id" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>{const v=JSON.parse(s);if(v.authorization?.kind!=="standing")process.exit(1)})'
  echo 'Synthetic participant created and completed work with local revision and test evidence.';;
 negative)
  [ -n "$service" ] && [ "$(docker inspect --format '{{.State.Running}}' "$service")" = true ] || { echo 'Candidate Product service is not running.' >&2; exit 1; }
  port=$(docker port "$service" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$port" ] || exit 1
  GARDEN_PRODUCT_API="http://127.0.0.1:$port"; GARDEN_TENANT=first.synthetic; GARDEN_PARTICIPANT_TOKEN=$(cat "$state/participant-token"); export GARDEN_PRODUCT_API GARDEN_TENANT GARDEN_PARTICIPANT_TOKEN
  cli=components/registry/dist/domains/product/cli.js; node "$cli" node product:synthetic >/dev/null
  before=$(docker exec "$database" psql -U garden_first_admin -d garden_first_fixture -At -c 'SELECT max(seq) FROM first_product.operations')
  suffix=$(openssl rand -hex 12)
  for kind in out-of-scope product-change; do
   payload=$(node -e 'const [kind,suffix]=process.argv.slice(1);let intents;if(kind==="out-of-scope"){const id="work:denied-"+suffix;intents=[{kind:"CreateNode",payload:{node_id:id,title:"Denied",meta:{ledger_id:"product",schema_version:"1.0.0",resource_type:"work-item",data:{description:"Outside delegated increment",snapshotMetadata:{increment:"F2",status:"planned"}}}}},{kind:"CreateLink",payload:{link_id:"link:denied-"+suffix,from_node_id:"job:synthetic",to_node_id:id,type:"contains"}}]}else{intents=[{kind:"AmendNode",payload:{node_id:"product:synthetic",title:"Synthetic Product",meta:{ledger_id:"product",schema_version:"1.0.0",resource_type:"product",data:{description:"Synthetic verification context",purpose:"Unauthorised purpose"}}}}]}process.stdout.write(JSON.stringify({intents}))' "$kind" "$suffix")
   plan=$(printf '%s' "$payload" | node "$cli" plan); plan_id=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).id))'); plan_hash=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).hash))')
   if node "$cli" apply "$plan_id" "$plan_hash" standing:grant:synthetic-routine >/dev/null 2>&1; then echo 'A forbidden synthetic effect was accepted.' >&2; exit 1; fi
  done
  node "$cli" node product:synthetic >/dev/null
  after=$(docker exec "$database" psql -U garden_first_admin -d garden_first_fixture -At -c 'SELECT max(seq) FROM first_product.operations'); [ "$before" = "$after" ] || { echo 'Denied action changed authoritative history.' >&2; exit 1; }
  echo 'Synthetic out-of-scope and Product purpose changes were denied; history retained.';;
 fingerprint)
  [ "$(docker inspect --format '{{.State.Running}}' "$database")" = true ] || { echo 'Candidate database is not running.' >&2; exit 1; }
  for schema in first_product first_people first_decision; do
   query="SELECT count(*)::text || ':' || md5(COALESCE(string_agg(to_jsonb(t)::text, '|' ORDER BY seq), '')) FROM $schema.operations t"
   value=$(docker exec "$database" psql -U garden_first_admin -d garden_first_fixture -At -c "$query"); printf '%s %s\n' "$schema" "$value"
  done;;
 backup)
  [ "$(docker inspect --format '{{.State.Running}}' "$database")" = true ] || { echo 'Candidate database is not running.' >&2; exit 1; }
  stamp=$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 6); file="$state/backups/$stamp.dump"
  umask 077; (set -C; docker exec "$database" pg_dump -U garden_first_admin --format=custom --no-owner --no-privileges --schema=first_product --schema=first_people --schema=first_decision garden_first_fixture > "$file") || { echo 'Backup failed; any partial file is retained.' >&2; exit 1; }
  shasum -a 256 "$file" | awk '{print $1}' > "$file.sha256"
  bundle="$file.evidence"; mkdir "$bundle"; : > "$bundle/manifest.sha256"
  for evidence in "$state"/evidence/*.log; do
   [ -e "$evidence" ] || continue
   [ -f "$evidence" ] && [ ! -L "$evidence" ] || { echo 'Unsafe evidence source; partial backup retained.' >&2; exit 1; }
   basename=${evidence##*/}; case "$basename" in *.log) stem=${basename%.log};; *) echo 'Invalid evidence name.' >&2; exit 1;; esac
   case "$stem" in ''|*[!0-9a-f]*) echo 'Invalid evidence name.' >&2; exit 1;; esac
   cp -p "$evidence" "$bundle/$basename"
   digest=$(shasum -a 256 "$bundle/$basename" | awk '{print $1}'); source_digest=$(shasum -a 256 "$evidence" | awk '{print $1}')
   [ "$digest" = "$source_digest" ] || { echo 'Evidence changed during backup; partial backup retained.' >&2; exit 1; }
   printf '%s %s\n' "$digest" "$basename" >> "$bundle/manifest.sha256"
  done
  echo "Synthetic backup created: $stamp.dump";;
 restore-test)
  name=${2:-}; case "$name" in ''|*[!0-9A-Za-z.-]*|.*|*..*) echo 'A backup basename is required.' >&2; exit 1;; esac
  case "$name" in *.dump) ;; *) echo 'Invalid backup name.' >&2; exit 1;; esac
  file="$state/backups/$name"; [ -f "$file" ] && [ ! -L "$file" ] && [ -f "$file.sha256" ] && [ ! -L "$file.sha256" ] || { echo 'Backup or checksum unavailable.' >&2; exit 1; }
  expected=$(cat "$file.sha256"); actual=$(shasum -a 256 "$file" | awk '{print $1}'); [ "$expected" = "$actual" ] || { echo 'Backup checksum mismatch.' >&2; exit 1; }
  [ "$(docker inspect --format '{{.State.Running}}' "$database")" = true ] || { echo 'Candidate database is not running.' >&2; exit 1; }
  suffix=$(openssl rand -hex 12); target="garden_first_restore_$suffix"
  bundle="$file.evidence"; [ -d "$bundle" ] && [ ! -L "$bundle" ] && [ -f "$bundle/manifest.sha256" ] && [ ! -L "$bundle/manifest.sha256" ] || { echo 'Evidence bundle missing; refusing incomplete restore.' >&2; exit 1; }
  mkdir -p "$state/recoveries"; recovery="$state/recoveries/$suffix"; mkdir "$recovery"; mkdir "$recovery/evidence"
  recovered_evidence=''; recovered_name=''
  while IFS=' ' read -r digest basename; do
   [ -n "$digest" ] || continue
   case "$digest" in ''|*[!0-9a-f]*) echo 'Invalid evidence digest.' >&2; exit 1;; esac
   [ "${#digest}" -eq 64 ] || { echo 'Invalid evidence digest length.' >&2; exit 1; }
   case "$basename" in *.log) stem=${basename%.log};; *) echo 'Invalid evidence name.' >&2; exit 1;; esac
   case "$stem" in ''|*[!0-9a-f]*) echo 'Invalid evidence name.' >&2; exit 1;; esac
   [ -f "$bundle/$basename" ] && [ ! -L "$bundle/$basename" ] || { echo 'Evidence missing from backup.' >&2; exit 1; }
   actual_digest=$(shasum -a 256 "$bundle/$basename" | awk '{print $1}'); [ "$digest" = "$actual_digest" ] || { echo 'Evidence checksum mismatch.' >&2; exit 1; }
   cp -p "$bundle/$basename" "$recovery/evidence/$basename"
   copied_digest=$(shasum -a 256 "$recovery/evidence/$basename" | awk '{print $1}'); [ "$digest" = "$copied_digest" ] || exit 1
  done < "$bundle/manifest.sha256"
  docker exec "$database" createdb -U garden_first_admin "$target"
  printf '%s\n' "$target" >> "$state/restore-databases"
  docker exec -i "$database" pg_restore -U garden_first_admin --exit-on-error --no-owner --no-privileges -d "$target" < "$file" || { echo 'Restore failed; the separate target is retained.' >&2; exit 1; }
  # Select evidence whose backed-up bytes also match a recorded Material hash.
  while IFS=' ' read -r digest basename; do
   [ -n "$digest" ] || continue; stem=${basename%.log}
   count=$(docker exec "$database" psql -U garden_first_admin -d "$target" -At -c "SELECT count(*) FROM first_product.materials WHERE material_id='material:test-$stem' AND node_id='work:session-$stem' AND hash='sha256:$digest' AND retired_seq IS NULL")
   if [ "$count" = 1 ]; then recovered_evidence="$recovery/evidence/$basename"; recovered_name=$basename; fi
  done < "$bundle/manifest.sha256"
  [ -n "$recovered_evidence" ] || { echo 'No backed-up evidence matched an authoritative Material hash; target retained.' >&2; exit 1; }
  for spec in first_product:operations:seq first_product:nodes:node_id first_product:links:link_id first_product:materials:material_id first_product:garden_ledger_identity:ledger_id first_people:operations:seq first_people:nodes:node_id first_people:garden_genesis:owner_id first_decision:operations:seq first_decision:nodes:node_id; do
   schema=${spec%%:*}; rest=${spec#*:}; table=${rest%%:*}; ordering=${rest#*:}
   query="SELECT count(*)::text || ':' || md5(COALESCE(string_agg(to_jsonb(t)::text, '|' ORDER BY $ordering), '')) FROM $schema.$table t"
   original=$(docker exec "$database" psql -U garden_first_admin -d garden_first_fixture -At -c "$query"); restored=$(docker exec "$database" psql -U garden_first_admin -d "$target" -At -c "$query")
   [ "$original" = "$restored" ] || { echo "Restore comparison failed for $schema.$table; target retained." >&2; exit 1; }
  done
  source_before=$(docker exec "$database" psql -U garden_first_admin -d garden_first_fixture -At -c 'SELECT max(seq) FROM first_product.operations')
  public=$(cat "$state/issuer-public"); base="postgres://garden_first_admin:$password@garden-first-db:5432/$target?sslmode=disable"
  restored_service=$(docker create --name "garden-first-$id-restore-$suffix" --label "garden.first.synthetic=$id" --network "garden-first-$id" -p 127.0.0.1::8080 --entrypoint /garden-ledger -e "GARDEN_TARGET_DSN=$base&search_path=first_product" -e "GARDEN_PEOPLE_DSN=$base&search_path=first_people" -e "GARDEN_DECISION_DSN=$base&search_path=first_decision" -e GARDEN_TENANT=first.synthetic -e GARDEN_LEDGER_ID=product -e GARDEN_ISSUER=first-synthetic-issuer -e GARDEN_AUDIENCE=garden-first-synthetic -e "GARDEN_AUTH_ED25519_PUBLIC_BASE64=$public" -e GARDEN_BIND=0.0.0.0:8080 -e GARDEN_CONTAINER_BIND=synthetic-loopback-published postgres:17)
  trap 'if [ -n "${restored_service:-}" ]; then docker stop "$restored_service" >/dev/null 2>&1 || true; fi' EXIT HUP INT TERM
  printf '%s\n' "$restored_service" >> "$state/restore-services"; docker cp "$state/bin/garden-ledger-linux" "$restored_service:/garden-ledger"; docker start "$restored_service" >/dev/null
  restore_port=$(docker port "$restored_service" 8080/tcp | sed -n 's/^127\.0\.0\.1://p'); [ -n "$restore_port" ] || exit 1
  attempt=0; while :; do
   code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$restore_port/v1/ledgers/product/node?id=readiness" || true); [ "$code" = 401 ] && break
   [ "$(docker inspect --format '{{.State.Running}}' "$restored_service")" = true ] || { echo 'Restore service failed; target retained.' >&2; exit 1; }
   attempt=$((attempt+1)); [ "$attempt" -lt 30 ] || exit 1; sleep 1
  done
  GARDEN_PRODUCT_API="http://127.0.0.1:$restore_port"; GARDEN_TENANT=first.synthetic; GARDEN_PARTICIPANT_TOKEN=$(cat "$state/participant-token"); export GARDEN_PRODUCT_API GARDEN_TENANT GARDEN_PARTICIPANT_TOKEN
  cli=components/registry/dist/domains/product/cli.js; item="work:restore-$suffix"; link="link:restore-$suffix"
  create=$(node -e 'const [id,link]=process.argv.slice(1);const meta={ledger_id:"product",schema_version:"1.0.0",resource_type:"work-item",data:{description:"Verify recovered participation",snapshotMetadata:{increment:"F1",status:"planned"}}};process.stdout.write(JSON.stringify({intents:[{kind:"CreateNode",payload:{node_id:id,title:"Synthetic recovery verification",meta}},{kind:"CreateLink",payload:{link_id:link,from_node_id:"job:synthetic",to_node_id:id,type:"contains"}}]}))' "$item" "$link")
  plan=$(printf '%s' "$create" | node "$cli" plan); plan_id=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).id))'); plan_hash=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).hash))')
  node "$cli" apply "$plan_id" "$plan_hash" standing:grant:synthetic-routine | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>{const v=JSON.parse(s);const token=process.env.GARDEN_PARTICIPANT_TOKEN;const p=JSON.parse(Buffer.from(token.split(".")[0],"base64url").toString());if(v.authorization?.credential_id!==p.credential_id)process.exit(1)})'
  restored_url=$(node --input-type=module -e 'import {pathToFileURL} from "node:url";process.stdout.write(pathToFileURL(process.argv[1]).href)' "$recovered_evidence")
  evidence_sha=$(shasum -a 256 "$recovered_evidence" | awk '{print $1}'); evidence_size=$(wc -c < "$recovered_evidence" | tr -d ' ')
  complete=$(node -e 'const [id,ev,suffix,name,digest,size]=process.argv.slice(1);const meta={ledger_id:"product",schema_version:"1.0.0",resource_type:"work-item",data:{description:"Verify recovered participation",snapshotMetadata:{increment:"F1",status:"complete"}}};process.stdout.write(JSON.stringify({intents:[{kind:"AmendNode",payload:{node_id:id,title:"Synthetic recovery verification",meta}},{kind:"CreateMaterial",payload:{material_id:"material:recovered-"+suffix,node_id:id,content_ref:ev,media_type:"text/plain",byte_size:Number(size),hash:"sha256:"+digest,meta:{title:"Restored verification output",relationship:"evidence",source_file:name,source_material:"material:test-"+name.slice(0,-4)}}}]}))' "$item" "$restored_url" "$suffix" "$recovered_name" "$evidence_sha" "$evidence_size")
  plan=$(printf '%s' "$complete" | node "$cli" plan); plan_id=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).id))'); plan_hash=$(printf '%s' "$plan" | node -e 'let s="";process.stdin.on("data",x=>s+=x);process.stdin.on("end",()=>process.stdout.write(JSON.parse(s).hash))')
  node "$cli" apply "$plan_id" "$plan_hash" standing:grant:synthetic-routine >/dev/null
  source_after=$(docker exec "$database" psql -U garden_first_admin -d garden_first_fixture -At -c 'SELECT max(seq) FROM first_product.operations'); [ "$source_before" = "$source_after" ] || { echo 'Source changed during restoration; target retained.' >&2; exit 1; }
  docker stop "$restored_service" >/dev/null
  restored_service=''
  trap - EXIT HUP INT TERM
  echo 'Separate synthetic database restored and participant continued; source retained.';;
 *) echo 'Usage: scripts/first-garden.sh provision|start|stop|status|verify|interact|negative|renew|fingerprint|backup|restore-test <backup-basename>' >&2; exit 2;;
esac
