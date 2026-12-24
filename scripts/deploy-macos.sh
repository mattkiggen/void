#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST=""
ARCH=""
DNS_ADDR=":53"
HTTP_ADDR=":8080"
DATA_DIR="/var/lib/void"
COPY_DB=0

usage() {
  cat <<'EOF'
Usage: ./scripts/deploy-macos.sh <user@host> [options]

Cross-compiles Void for macOS and deploys it as a LaunchDaemon on a remote Mac mini via SSH.

Options:
  --arch arm64|amd64   Target CPU architecture (default: auto-detected via ssh uname -m)
  --dns-addr ADDR      DNS listen address on remote Mac (default: :53)
  --http-addr ADDR     Web UI listen address on remote Mac (default: :8080)
  --data-dir DIR       SQLite data directory on remote Mac (default: /var/lib/void)
  --copy-db            Copy local ./data/void.db if remote data-dir has no void.db yet
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      [[ $# -ge 2 ]] || { echo "Error: --arch requires a value" >&2; exit 1; }
      ARCH="$2"
      shift 2
      ;;
    --dns-addr)
      [[ $# -ge 2 ]] || { echo "Error: --dns-addr requires a value" >&2; exit 1; }
      DNS_ADDR="$2"
      shift 2
      ;;
    --http-addr)
      [[ $# -ge 2 ]] || { echo "Error: --http-addr requires a value" >&2; exit 1; }
      HTTP_ADDR="$2"
      shift 2
      ;;
    --data-dir)
      [[ $# -ge 2 ]] || { echo "Error: --data-dir requires a value" >&2; exit 1; }
      DATA_DIR="$2"
      shift 2
      ;;
    --copy-db)
      COPY_DB=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -z "$HOST" ]]; then
        HOST="$1"
        shift
      else
        echo "Unexpected argument: $1" >&2
        usage >&2
        exit 1
      fi
      ;;
  esac
done

if [[ -z "$HOST" ]]; then
  echo "Error: target <user@host> is required." >&2
  usage >&2
  exit 1
fi

if [[ -z "$ARCH" ]]; then
  echo "Detecting remote architecture on ${HOST}..."
  REMOTE_UNAME="$(ssh "$HOST" uname -m)"
  case "$REMOTE_UNAME" in
    arm64|aarch64)
      ARCH="arm64"
      ;;
    x86_64|amd64)
      ARCH="amd64"
      ;;
    *)
      echo "Error: unsupported remote architecture '${REMOTE_UNAME}'. Pass --arch arm64|amd64." >&2
      exit 1
      ;;
  esac
elif [[ "$ARCH" != "arm64" && "$ARCH" != "amd64" ]]; then
  echo "Error: --arch must be 'arm64' or 'amd64' (got '${ARCH}')." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/void-darwin-${ARCH}.XXXXXX")"
TMP_BIN="${TMP_DIR}/void"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "Building Void for darwin/${ARCH}..."
(
  cd "$REPO_ROOT"
  # .NET calls the amd64 architecture x64.
  dotnet publish src/Void -c Release -r "osx-${ARCH/amd64/x64}" -o "$TMP_DIR"
)

echo "Uploading binary and installer to ${HOST}..."
scp "$TMP_BIN" "${HOST}:/tmp/void"
scp "${SCRIPT_DIR}/install-macos.sh" "${HOST}:/tmp/install-macos.sh"

COPY_DB_CMD=""
LOCAL_DB="${REPO_ROOT}/data/void.db"
if [[ "$COPY_DB" -eq 1 ]]; then
  if [[ -f "$LOCAL_DB" ]]; then
    echo "Uploading local ${LOCAL_DB} (will only seed if remote void.db does not exist)..."
    scp "$LOCAL_DB" "${HOST}:/tmp/void.db"
    Q_DATA_DIR="$(printf '%q' "$DATA_DIR")"
    COPY_DB_CMD="sudo mkdir -p ${Q_DATA_DIR} && if [[ ! -f ${Q_DATA_DIR}/void.db ]]; then sudo mv /tmp/void.db ${Q_DATA_DIR}/void.db && sudo chown root:wheel ${Q_DATA_DIR}/void.db && sudo chmod 644 ${Q_DATA_DIR}/void.db && echo 'Seeded initial void.db.'; else echo 'Remote void.db already exists; skipping seed.' && rm -f /tmp/void.db; fi && "
  else
    echo "Warning: --copy-db passed, but ${LOCAL_DB} does not exist; skipping DB copy." >&2
  fi
fi

Q_DNS="$(printf '%q' "$DNS_ADDR")"
Q_HTTP="$(printf '%q' "$HTTP_ADDR")"
Q_DATA="$(printf '%q' "$DATA_DIR")"

REMOTE_CMD="${COPY_DB_CMD}sudo bash /tmp/install-macos.sh --binary /tmp/void --dns-addr ${Q_DNS} --http-addr ${Q_HTTP} --data-dir ${Q_DATA} && rm -f /tmp/void /tmp/install-macos.sh"

echo "Installing and starting Void LaunchDaemon on ${HOST} (sudo password may be requested)..."
ssh -t "$HOST" "$REMOTE_CMD"
