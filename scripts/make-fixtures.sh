#!/usr/bin/env bash
#
# Regenerate the synthetic SQLite databases used by the ASC-RS fixtures.
#
#   scripts/make-fixtures.sh          recreate the five fixture databases
#   scripts/make-fixtures.sh --check  validate JSON and report database tables
#
# History, Cookies, places.sqlite and the two synthetic startup databases are
# replaced from the SQL below. The script is idempotent: each database is
# deleted and recreated, so rerunning never duplicates rows.
# If `sqlite3` is not installed, a schema summary is printed, the existing
# files are left alone and the script exits successfully.
#
# Safety: this script only writes under fixtures/. It refuses to run when the
# fixture directory resolves through reference/.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
FIXTURES="$REPO_ROOT/fixtures"
WINDOWS_ROOT="$FIXTURES/windows-root"

case "$FIXTURES/" in
  */reference/*)
    echo "refusing to write fixtures through reference/: $FIXTURES" >&2
    exit 1
    ;;
esac

MODE="regenerate"
SQLITE3="${SQLITE3:-sqlite3}"
if [[ "${1:-}" == "--check" ]]; then
  MODE="check"
elif [[ $# -gt 0 ]]; then
  echo "usage: $0 [--check]" >&2
  exit 2
fi

CHROME_DIR="$WINDOWS_ROOT/Users/Test/AppData/Local/Google/Chrome/User Data/Default"
FIREFOX_PROFILE="$WINDOWS_ROOT/Users/Test/AppData/Roaming/Mozilla/Firefox/Profiles/test.default"
ASC_DB_DIR="$WINDOWS_ROOT/Program Files (x86)/IObit/Advanced SystemCare/Database"
HISTORY_DB="$CHROME_DIR/History"
COOKIES_DB="$CHROME_DIR/Cookies"
PLACES_DB="$FIREFOX_PROFILE/places.sqlite"
STARTUP_WHITE_DB="$ASC_DB_DIR/startupWhite.db"
STARTUP_BLACK_DB="$ASC_DB_DIR/startupBlack.db"

# ---------------------------------------------------------------------------
# Chromium History. Timestamps are WebKit microseconds since 1601-01-01.
# ---------------------------------------------------------------------------
read -r -d '' HISTORY_SQL <<'SQL' || true
PRAGMA journal_mode = DELETE;
PRAGMA user_version = 68;
BEGIN;

CREATE TABLE meta (
  key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY,
  value LONGVARCHAR
);
INSERT INTO meta(key, value) VALUES
  ('version', '68'),
  ('last_compatible_version', '68'),
  ('brand', 'SyntheticFixture'),
  ('fixture', 'asc-rs');

CREATE TABLE urls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  url LONGVARCHAR,
  title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0 NOT NULL,
  typed_count INTEGER DEFAULT 0 NOT NULL,
  last_visit_time INTEGER NOT NULL,
  hidden INTEGER DEFAULT 0 NOT NULL
);
INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden) VALUES
  (1, 'https://www.example.invalid/', 'Example Domain', 5, 1,
      (strftime('%s','2026-11-20 10:15:00') + 11644473600) * 1000000, 0),
  (2, 'https://docs.example.invalid/rust/synthetic', 'Synthetic Rust Notes', 3, 1,
      (strftime('%s','2026-11-19 16:42:11') + 11644473600) * 1000000, 0),
  (3, 'https://news.example.invalid/tech/2026', 'Fixture Tech News', 2, 0,
      (strftime('%s','2026-11-18 09:12:44') + 11644473600) * 1000000, 0),
  (4, 'https://shop.example.invalid/cart', 'Shopping Cart', 1, 0,
      (strftime('%s','2026-11-17 21:03:09') + 11644473600) * 1000000, 0),
  (5, 'https://mail.example.invalid/inbox', 'Inbox', 4, 1,
      (strftime('%s','2026-11-21 07:55:31') + 11644473600) * 1000000, 0),
  (6, 'https://intranet.example.invalid/', 'Intranet Home', 1, 0,
      (strftime('%s','2026-11-16 12:00:00') + 11644473600) * 1000000, 0),
  (7, 'file:///C:/Users/Test/Documents/Important/keep.txt', 'keep.txt', 1, 0,
      (strftime('%s','2026-11-15 08:30:00') + 11644473600) * 1000000, 0);

CREATE TABLE visits (
  id INTEGER PRIMARY KEY,
  url INTEGER NOT NULL,
  visit_time INTEGER NOT NULL,
  from_visit INTEGER,
  transition INTEGER DEFAULT 0 NOT NULL,
  segment_id INTEGER,
  visit_duration INTEGER DEFAULT 0 NOT NULL,
  incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,
  opener_visit INTEGER
);
INSERT INTO visits(id, url, visit_time, from_visit, transition, segment_id, visit_duration, incremented_omnibox_typed_score, opener_visit) VALUES
  (1, 1, (strftime('%s','2026-11-20 10:12:00') + 11644473600) * 1000000, 0, 805306368, 1, 42000000, 1, 0),
  (2, 1, (strftime('%s','2026-11-20 10:15:00') + 11644473600) * 1000000, 1, 805306368, 1, 15000000, 0, 0),
  (3, 2, (strftime('%s','2026-11-19 16:40:30') + 11644473600) * 1000000, 0, 805306368, 2, 101000000, 1, 0),
  (4, 2, (strftime('%s','2026-11-19 16:42:11') + 11644473600) * 1000000, 3, 805306368, 2, 20000000, 0, 0),
  (5, 3, (strftime('%s','2026-11-18 09:12:44') + 11644473600) * 1000000, 0, 805306368, 3, 64000000, 0, 0),
  (6, 4, (strftime('%s','2026-11-17 21:03:09') + 11644473600) * 1000000, 0, 805306368, 4, 9000000, 0, 0),
  (7, 5, (strftime('%s','2026-11-21 07:55:31') + 11644473600) * 1000000, 0, 805306368, 5, 31000000, 1, 0),
  (8, 6, (strftime('%s','2026-11-16 12:00:00') + 11644473600) * 1000000, 0, 805306368, 6, 5000000, 0, 0),
  (9, 7, (strftime('%s','2026-11-15 08:30:00') + 11644473600) * 1000000, 0, 805306368, 7, 0, 0, 0);

CREATE TABLE visit_source (
  id INTEGER PRIMARY KEY,
  source INTEGER NOT NULL
);
INSERT INTO visit_source(id, source) VALUES (1,0),(2,0),(3,0),(4,0),(5,0),(6,0),(7,0),(8,0),(9,0);

CREATE TABLE keyword_search_terms (
  keyword_id INTEGER NOT NULL,
  url_id INTEGER NOT NULL,
  term LONGVARCHAR NOT NULL,
  normalized_term LONGVARCHAR NOT NULL
);
INSERT INTO keyword_search_terms(keyword_id, url_id, term, normalized_term) VALUES
  (1, 2, 'synthetic rust fixture', 'synthetic rust fixture'),
  (2, 3, 'fixture tech news', 'fixture tech news');

CREATE TABLE downloads (
  id INTEGER PRIMARY KEY,
  guid VARCHAR NOT NULL,
  current_path LONGVARCHAR NOT NULL,
  target_path LONGVARCHAR NOT NULL,
  start_time INTEGER NOT NULL,
  received_bytes INTEGER NOT NULL,
  total_bytes INTEGER NOT NULL,
  state INTEGER NOT NULL,
  danger_type INTEGER NOT NULL,
  interrupt_reason INTEGER NOT NULL,
  hash BLOB,
  end_time INTEGER NOT NULL,
  opened INTEGER NOT NULL,
  last_access_time INTEGER NOT NULL,
  transient INTEGER NOT NULL,
  referrer VARCHAR NOT NULL,
  site_url VARCHAR NOT NULL,
  tab_url VARCHAR NOT NULL,
  tab_referrer_url VARCHAR NOT NULL,
  http_method VARCHAR,
  by_ext_id VARCHAR,
  by_ext_name VARCHAR,
  etag VARCHAR,
  last_modified VARCHAR,
  mime_type VARCHAR,
  original_mime_type VARCHAR
);
INSERT INTO downloads(id, guid, current_path, target_path, start_time, received_bytes, total_bytes, state, danger_type, interrupt_reason, hash, end_time, opened, last_access_time, transient, referrer, site_url, tab_url, tab_referrer_url, http_method, mime_type, original_mime_type) VALUES
  (1, '00000000-0000-4000-8000-000000000001',
      '/home/test/Downloads/fixture-report.pdf', '/home/test/Downloads/fixture-report.pdf',
      (strftime('%s','2026-11-18 09:20:00') + 11644473600) * 1000000, 182734, 182734, 1, 0, 0,
      NULL, (strftime('%s','2026-11-18 09:20:04') + 11644473600) * 1000000, 1,
      (strftime('%s','2026-11-19 08:00:00') + 11644473600) * 1000000, 0,
      'https://www.example.invalid/', 'https://www.example.invalid/',
      'https://www.example.invalid/', '', 'GET', 'application/pdf', 'application/pdf'),
  (2, '00000000-0000-4000-8000-000000000002',
      '/home/test/Downloads/fixture-image.png', '/home/test/Downloads/fixture-image.png',
      (strftime('%s','2026-11-17 21:05:00') + 11644473600) * 1000000, 4096, 8192, 2, 0, 0,
      NULL, (strftime('%s','2026-11-17 21:05:02') + 11644473600) * 1000000, 0,
      (strftime('%s','2026-11-17 21:05:02') + 11644473600) * 1000000, 0,
      'https://shop.example.invalid/cart', 'https://shop.example.invalid/',
      'https://shop.example.invalid/cart', '', 'GET', 'image/png', 'image/png');

CREATE TABLE downloads_url_chains (
  id INTEGER NOT NULL,
  chain_index INTEGER NOT NULL,
  url LONGVARCHAR NOT NULL,
  PRIMARY KEY (id, chain_index)
);
INSERT INTO downloads_url_chains(id, chain_index, url) VALUES
  (1, 0, 'https://www.example.invalid/fixture-report.pdf'),
  (2, 0, 'https://shop.example.invalid/fixture-image.png');

COMMIT;
SQL

# ---------------------------------------------------------------------------
# Chromium Cookies. Values are synthetic; encrypted_value blobs start with the
# v10 marker but contain no real key material.
# ---------------------------------------------------------------------------
read -r -d '' COOKIES_SQL <<'SQL' || true
PRAGMA journal_mode = DELETE;
PRAGMA user_version = 24;
BEGIN;

CREATE TABLE meta (
  key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY,
  value LONGVARCHAR
);
INSERT INTO meta(key, value) VALUES
  ('version', '24'),
  ('last_compatible_version', '24'),
  ('fixture', 'asc-rs');

CREATE TABLE cookies (
  creation_utc INTEGER NOT NULL,
  host_key TEXT NOT NULL,
  top_frame_site_key TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  encrypted_value BLOB DEFAULT '',
  path TEXT NOT NULL,
  expires_utc INTEGER NOT NULL,
  is_secure INTEGER NOT NULL,
  is_httponly INTEGER NOT NULL,
  last_access_utc INTEGER NOT NULL,
  has_expires INTEGER NOT NULL DEFAULT 1,
  is_persistent INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 1,
  samesite INTEGER NOT NULL DEFAULT -1,
  source_scheme INTEGER NOT NULL DEFAULT 0,
  source_port INTEGER NOT NULL DEFAULT -1,
  last_update_utc INTEGER NOT NULL DEFAULT 0,
  source_type INTEGER NOT NULL DEFAULT 0,
  has_cross_site_ancestor INTEGER NOT NULL DEFAULT 0
);
INSERT INTO cookies(creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite, source_scheme, source_port, last_update_utc, source_type, has_cross_site_ancestor) VALUES
  ((strftime('%s','2026-11-01 08:00:00') + 11644473600) * 1000000,
   '.example.invalid', '', 'session_id', 'synthetic-session-0001', X'',
   '/', (strftime('%s','2027-11-01 08:00:00') + 11644473600) * 1000000, 1, 1,
   (strftime('%s','2026-11-20 10:15:00') + 11644473600) * 1000000, 1, 1, 1, -1, 2, 443, 0, 0, 0),
  ((strftime('%s','2026-11-02 09:10:00') + 11644473600) * 1000000,
   '.example.invalid', '', 'theme', 'fixture-dark', X'',
   '/', (strftime('%s','2027-11-02 09:10:00') + 11644473600) * 1000000, 1, 0,
   (strftime('%s','2026-11-19 18:01:00') + 11644473600) * 1000000, 1, 1, 1, -1, 2, 443, 0, 0, 0),
  ((strftime('%s','2026-11-03 11:30:00') + 11644473600) * 1000000,
   '.example.invalid', '', 'consent', 'synthetic-consent-v1', X'',
   '/', (strftime('%s','2027-11-03 11:30:00') + 11644473600) * 1000000, 1, 0,
   (strftime('%s','2026-11-21 07:55:31') + 11644473600) * 1000000, 1, 1, 1, -1, 2, 443, 0, 0, 0),
  ((strftime('%s','2026-11-04 14:45:00') + 11644473600) * 1000000,
   'docs.example.invalid', '', 'pref', '', X'763130000102030405060708090a0b0c0d0e0f',
   '/rust', (strftime('%s','2027-02-04 14:45:00') + 11644473600) * 1000000, 0, 0,
   (strftime('%s','2026-11-19 16:42:11') + 11644473600) * 1000000, 1, 1, 1, -1, 2, 443, 0, 0, 0),
  ((strftime('%s','2026-11-05 20:00:00') + 11644473600) * 1000000,
   'tracker.example.invalid', '', 'uid', '', X'763130101112131415161718191a1b1c1d1e1f',
   '/', (strftime('%s','2027-05-05 20:00:00') + 11644473600) * 1000000, 0, 0,
   (strftime('%s','2026-11-18 09:12:44') + 11644473600) * 1000000, 1, 1, 1, -1, 2, 443, 0, 0, 0);

COMMIT;
SQL

# ---------------------------------------------------------------------------
# Firefox places.sqlite. Dates are Unix microseconds, as used by Places.
# ---------------------------------------------------------------------------
read -r -d '' PLACES_SQL <<'SQL' || true
PRAGMA journal_mode = DELETE;
PRAGMA user_version = 67;
BEGIN;

CREATE TABLE moz_origins (
  id INTEGER PRIMARY KEY,
  prefix TEXT NOT NULL,
  host TEXT NOT NULL,
  frecency INTEGER NOT NULL,
  recalc_frecency INTEGER NOT NULL DEFAULT 0,
  alt_frecency INTEGER,
  recalc_alt_frecency INTEGER NOT NULL DEFAULT 0,
  UNIQUE (prefix, host)
);
INSERT INTO moz_origins(id, prefix, host, frecency, recalc_frecency) VALUES
  (1, 'https://', 'www.example.invalid', 120, 0),
  (2, 'https://', 'docs.example.invalid', 90, 0),
  (3, 'https://', 'news.example.invalid', 60, 0),
  (4, 'https://', 'shop.example.invalid', 30, 0),
  (5, 'file://', '', 10, 0);

CREATE TABLE moz_places (
  id INTEGER PRIMARY KEY,
  url LONGVARCHAR,
  title LONGVARCHAR,
  rev_host LONGVARCHAR,
  visit_count INTEGER DEFAULT 0,
  hidden INTEGER DEFAULT 0 NOT NULL,
  typed INTEGER DEFAULT 0 NOT NULL,
  frecency INTEGER DEFAULT -1 NOT NULL,
  last_visit_date INTEGER,
  guid TEXT,
  foreign_count INTEGER DEFAULT 0 NOT NULL,
  url_hash INTEGER DEFAULT 0 NOT NULL,
  description TEXT,
  preview_image_url TEXT,
  site_name TEXT,
  origin_id INTEGER REFERENCES moz_origins(id),
  recalc_frecency INTEGER NOT NULL DEFAULT 0,
  alt_frecency INTEGER,
  recalc_alt_frecency INTEGER NOT NULL DEFAULT 0
);
INSERT INTO moz_places(id, url, title, rev_host, visit_count, hidden, typed, frecency, last_visit_date, guid, foreign_count, url_hash, origin_id) VALUES
  (1, 'https://www.example.invalid/', 'Example Domain', 'invalid.example.www.', 4, 0, 1, 120,
      strftime('%s','2026-11-20 10:15:00') * 1000000, 'aaaaaaaaaaa1', 0, 1001, 1),
  (2, 'https://docs.example.invalid/rust/synthetic', 'Synthetic Rust Notes', 'invalid.example.docs.', 3, 0, 1, 90,
      strftime('%s','2026-11-19 16:42:11') * 1000000, 'aaaaaaaaaaa2', 1, 1002, 2),
  (3, 'https://news.example.invalid/tech/2026', 'Fixture Tech News', 'invalid.example.news.', 2, 0, 0, 60,
      strftime('%s','2026-11-18 09:12:44') * 1000000, 'aaaaaaaaaaa3', 0, 1003, 3),
  (4, 'https://shop.example.invalid/cart', 'Shopping Cart', 'invalid.example.shop.', 1, 0, 0, 30,
      strftime('%s','2026-11-17 21:03:09') * 1000000, 'aaaaaaaaaaa4', 0, 1004, 4),
  (5, 'https://mail.example.invalid/inbox', 'Inbox', 'invalid.example.mail.', 3, 0, 1, 110,
      strftime('%s','2026-11-21 07:55:31') * 1000000, 'aaaaaaaaaaa5', 0, 1005, 1),
  (6, 'file:///C:/Users/Test/Documents/Important/keep.txt', 'keep.txt', '', 1, 0, 0, 10,
      strftime('%s','2026-11-15 08:30:00') * 1000000, 'aaaaaaaaaaa6', 0, 1006, 5);

CREATE TABLE moz_historyvisits (
  id INTEGER PRIMARY KEY,
  from_visit INTEGER,
  place_id INTEGER,
  visit_date INTEGER,
  visit_type INTEGER,
  session INTEGER
);
INSERT INTO moz_historyvisits(id, from_visit, place_id, visit_date, visit_type, session) VALUES
  (1, 0, 1, strftime('%s','2026-11-20 10:12:00') * 1000000, 1, 1),
  (2, 1, 1, strftime('%s','2026-11-20 10:15:00') * 1000000, 2, 1),
  (3, 0, 2, strftime('%s','2026-11-19 16:40:30') * 1000000, 1, 2),
  (4, 3, 2, strftime('%s','2026-11-19 16:42:11') * 1000000, 2, 2),
  (5, 0, 3, strftime('%s','2026-11-18 09:12:44') * 1000000, 1, 3),
  (6, 0, 4, strftime('%s','2026-11-17 21:03:09') * 1000000, 1, 4),
  (7, 0, 5, strftime('%s','2026-11-21 07:55:31') * 1000000, 1, 5),
  (8, 0, 6, strftime('%s','2026-11-15 08:30:00') * 1000000, 1, 6);

CREATE TABLE moz_bookmarks (
  id INTEGER PRIMARY KEY,
  type INTEGER,
  fk INTEGER DEFAULT NULL,
  parent INTEGER,
  position INTEGER,
  title LONGVARCHAR,
  keyword_id INTEGER,
  folder_type TEXT,
  dateAdded INTEGER,
  lastModified INTEGER,
  guid TEXT,
  syncStatus INTEGER NOT NULL DEFAULT 0,
  syncChangeCounter INTEGER NOT NULL DEFAULT 1
);
INSERT INTO moz_bookmarks(id, type, fk, parent, position, title, keyword_id, folder_type, dateAdded, lastModified, guid, syncStatus, syncChangeCounter) VALUES
  (1, 2, NULL, 0, 0, '', NULL, 'root', strftime('%s','2026-01-01 00:00:00') * 1000000,
      strftime('%s','2026-01-01 00:00:00') * 1000000, 'root________', 0, 1),
  (2, 2, NULL, 1, 0, 'menu', NULL, 'menu', strftime('%s','2026-01-01 00:00:00') * 1000000,
      strftime('%s','2026-01-01 00:00:00') * 1000000, 'menu________', 0, 1),
  (3, 1, 2, 2, 0, 'Synthetic Rust Notes',
      NULL, NULL, strftime('%s','2026-11-19 16:45:00') * 1000000,
      strftime('%s','2026-11-19 16:45:00') * 1000000, 'bbbbbbbbbbb1', 0, 1),
  (4, 1, 1, 2, 1, 'Example Domain',
      NULL, NULL, strftime('%s','2026-11-20 10:20:00') * 1000000,
      strftime('%s','2026-11-20 10:20:00') * 1000000, 'bbbbbbbbbbb2', 0, 1);

CREATE TABLE moz_inputhistory (
  place_id INTEGER,
  input LONGVARCHAR NOT NULL,
  use_count INTEGER,
  PRIMARY KEY (place_id, input)
);
INSERT INTO moz_inputhistory(place_id, input, use_count) VALUES
  (2, 'rust fixture', 2),
  (3, 'tech news', 1);

CREATE TABLE moz_meta (
  id INTEGER PRIMARY KEY,
  url_id INTEGER,
  key LONGVARCHAR NOT NULL,
  value LONGVARCHAR
);
INSERT INTO moz_meta(id, url_id, key, value) VALUES
  (1, NULL, 'bookmarks.migration', 'synthetic'),
  (2, 8, 'preview.image', 'https://www.example.invalid/preview.png');

COMMIT;
SQL

# ---------------------------------------------------------------------------
# Synthetic Startup Optimize databases. They contain only the fixture names;
# they are not copies of the shipped vendor databases.
# ---------------------------------------------------------------------------
read -r -d '' STARTUP_WHITE_SQL <<'SQL' || true
PRAGMA journal_mode = DELETE;
BEGIN;
CREATE TABLE whiteList (
  MD5 TEXT,
  StartupName TEXT,
  FileName TEXT,
  MFName TEXT,
  Type INTEGER
);
INSERT INTO whiteList(MD5, StartupName, FileName, MFName, Type) VALUES
  ('', 'ContosoSync', 'contososync.exe', 'Contoso Ltd.', 1),
  ('', 'Fabrikam Photo Editor', 'photoeditor.exe', 'Fabrikam, Inc.', 1);
CREATE TABLE signatureList (
  signature TEXT
);
INSERT INTO signatureList(signature) VALUES
  ('Microsoft Corporation'),
  ('Contoso Ltd.'),
  ('Fabrikam, Inc.');
COMMIT;
SQL

read -r -d '' STARTUP_BLACK_SQL <<'SQL' || true
PRAGMA journal_mode = DELETE;
BEGIN;
CREATE TABLE blackList (
  MD5 TEXT,
  StartupName TEXT,
  FileName TEXT,
  MFName TEXT,
  Type INTEGER
);
INSERT INTO blackList(MD5, StartupName, FileName, MFName, Type) VALUES
  ('', 'SystemBooster', 'sboost.exe', 'SystemBooster Inc.', 2),
  ('', 'SearchProtect', 'sp.exe', 'Unknown', 2);
COMMIT;
SQL

regenerate_sqlite() {
  local db="$1" sql="$2"
  mkdir -p -- "$(dirname -- "$db")"
  rm -f -- "$db" "$db-journal" "$db-wal" "$db-shm"
  printf '%s\n' "$sql" | "$SQLITE3" "$db" >/dev/null
  echo "wrote $db"
}

JSON_FILES=(
  "$FIXTURES/registry.json"
  "$FIXTURES/startup.json"
  "$FIXTURES/security-probe.json"
  "$FIXTURES/installed-apps.json"
  "$FIXTURES/backup/20261124-013200-000/manifest.json"
  "$WINDOWS_ROOT/Program Files/Contoso Widget Studio/uninstall.json"
  "$WINDOWS_ROOT/Program Files (x86)/Fabrikam Photo Editor/uninstall.json"
  "$WINDOWS_ROOT/Program Files (x86)/IObit/Advanced SystemCare/uninstall.json"
)

validate_json() {
  local failed=0 file
  for file in "${JSON_FILES[@]}"; do
    if [[ ! -f "$file" ]]; then
      echo "missing JSON: $file" >&2
      failed=1
      continue
    fi
    if command -v python3 >/dev/null 2>&1; then
      python3 -m json.tool "$file" >/dev/null || failed=1
    elif command -v jq >/dev/null 2>&1; then
      jq empty "$file" || failed=1
    fi
  done
  return "$failed"
}

if [[ "$MODE" == "check" ]]; then
  validate_json
  echo "JSON files are valid."
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$FIXTURES/backup/20261124-013200-000" <<'PY'
import hashlib
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
manifest = json.loads((root / "manifest.json").read_text())
failed = 0
for item in manifest["items"]:
    source = root / "mirror" / item["stored_path"]
    if item["kind"] == "directory":
        if not source.is_dir():
            print(f"missing mirrored directory: {source}", file=sys.stderr)
            failed = 1
        continue
    if not source.is_file():
        print(f"missing mirrored file: {source}", file=sys.stderr)
        failed = 1
        continue
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    if digest != item["sha256"]:
        print(f"hash mismatch: {source}", file=sys.stderr)
        failed = 1
if manifest["total_bytes"] != sum(item["size"] for item in manifest["items"]):
    print("manifest total_bytes does not match item sizes", file=sys.stderr)
    failed = 1
raise SystemExit(failed)
PY
    echo "backup mirror hashes are valid."
  fi
  if command -v "$SQLITE3" >/dev/null 2>&1; then
    for db in "$HISTORY_DB" "$COOKIES_DB" "$PLACES_DB" "$STARTUP_WHITE_DB" "$STARTUP_BLACK_DB"; do
      if [[ -f "$db" ]]; then
        echo "--- $db"
        "$SQLITE3" "$db" "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
      else
        echo "missing SQLite database: $db" >&2
      fi
    done
  else
    echo "sqlite3 not found; cannot inspect the databases." >&2
  fi
  exit 0
fi

if ! command -v "$SQLITE3" >/dev/null 2>&1; then
  cat >&2 <<'EOF'
sqlite3 was not found, so the SQLite fixture databases were not regenerated.

Schema summary (the authoritative SQL is embedded in this script):

  Chrome/Default/History
    meta(key, value)
    urls(id, url, title, visit_count, typed_count, last_visit_time, hidden)
    visits(id, url, visit_time, from_visit, transition, segment_id,
           visit_duration, incremented_omnibox_typed_score, opener_visit)
    visit_source(id, source)
    keyword_search_terms(keyword_id, url_id, term, normalized_term)
    downloads(...), downloads_url_chains(id, chain_index, url)

  Chrome/Default/Cookies
    meta(key, value)
    cookies(creation_utc, host_key, top_frame_site_key, name, value,
            encrypted_value, path, expires_utc, is_secure, is_httponly,
            last_access_utc, has_expires, is_persistent, priority, samesite,
            source_scheme, source_port, last_update_utc, source_type,
            has_cross_site_ancestor)

  Firefox/Profiles/test.default/places.sqlite
    moz_origins(id, prefix, host, frecency, ...)
    moz_places(id, url, title, rev_host, visit_count, hidden, typed, frecency,
               last_visit_date, guid, foreign_count, url_hash, ..., origin_id)
    moz_historyvisits(id, from_visit, place_id, visit_date, visit_type, session)
    moz_bookmarks(id, type, fk, parent, position, title, ..., guid)
    moz_inputhistory(place_id, input, use_count)
    moz_meta(id, url_id, key, value)

  Advanced SystemCare/Database/startupWhite.db
    whiteList(MD5, StartupName, FileName, MFName, Type)
    signatureList(signature)

  Advanced SystemCare/Database/startupBlack.db
    blackList(MD5, StartupName, FileName, MFName, Type)

Install sqlite3 (for example `apt install sqlite3`) and rerun this script; or
apply the embedded statements with any SQLite client. Existing database files
were left untouched.
EOF
  exit 0
fi

regenerate_sqlite "$HISTORY_DB" "$HISTORY_SQL"
regenerate_sqlite "$COOKIES_DB" "$COOKIES_SQL"
regenerate_sqlite "$PLACES_DB" "$PLACES_SQL"
regenerate_sqlite "$STARTUP_WHITE_DB" "$STARTUP_WHITE_SQL"
regenerate_sqlite "$STARTUP_BLACK_DB" "$STARTUP_BLACK_SQL"
validate_json

echo "fixture databases regenerated:"
"$SQLITE3" "$HISTORY_DB" "SELECT 'History urls=' || count(*) FROM urls;"
"$SQLITE3" "$COOKIES_DB" "SELECT 'Cookies rows=' || count(*) FROM cookies;"
"$SQLITE3" "$PLACES_DB" "SELECT 'places=' || count(*) || ' visits=' || (SELECT count(*) FROM moz_historyvisits) FROM moz_places;"
"$SQLITE3" "$STARTUP_WHITE_DB" "SELECT 'startup white=' || count(*) FROM whiteList;"
"$SQLITE3" "$STARTUP_BLACK_DB" "SELECT 'startup black=' || count(*) FROM blackList;"
echo "done; reference/ was not touched."
