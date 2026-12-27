#!/usr/bin/env bash
set -euo pipefail

# Verification imports must not add bytecode to the sealed source checkout.
export PYTHONDONTWRITEBYTECODE=1

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MOBILE_IOS_APP_READY=0
MOBILE_ANDROID_APP_READY=0
MOBILE_WG_EXIT_IMAGE_READY=0
PRODUCTION_IOS_IDLE_CPU_VERIFIED=0
cd "$ROOT_DIR"

source "$ROOT_DIR/scripts/release_common.sh"
source "$ROOT_DIR/scripts/lib-release-gate-timeout.sh"
source "$ROOT_DIR/scripts/lib-release-gate-timing.sh"
source "$ROOT_DIR/scripts/lib-release-gate-state.sh"
source "$ROOT_DIR/scripts/lib-release-gate-env-preflight.sh"
source "$ROOT_DIR/scripts/lib-release-gate-parallel.sh"
source "$ROOT_DIR/scripts/lib-release-gate-required-modes.sh"
source "$ROOT_DIR/scripts/lib-macos-vm-identity.sh"
source "$ROOT_DIR/scripts/lib-ubuntu-vm-imported-release.sh"
source "$ROOT_DIR/scripts/mobile_env.sh"
load_release_env "$ROOT_DIR"
load_env_file_defaults "${NVPN_ZAPSTORE_ENV_FILE:-$ROOT_DIR/.env.zapstore.local}"
load_mobile_env "$ROOT_DIR"
enable_deterministic_build_env "$ROOT_DIR"

export NVPN_IDLE_CPU_GATE="${NVPN_RELEASE_GATE_IDLE_CPU:-${NVPN_IDLE_CPU_GATE:-1}}"
export NVPN_IDLE_CPU_MAX_PERCENT="${NVPN_RELEASE_GATE_IDLE_CPU_MAX_PERCENT:-${NVPN_IDLE_CPU_MAX_PERCENT:-2}}"
export NVPN_LINUX_DAEMON_IDLE_CPU_MAX_PERCENT="${NVPN_LINUX_DAEMON_IDLE_CPU_MAX_PERCENT:-3}"
export NVPN_IDLE_CPU_SAMPLE_SECONDS="${NVPN_RELEASE_GATE_IDLE_CPU_SAMPLE_SECONDS:-${NVPN_IDLE_CPU_SAMPLE_SECONDS:-60}}"
export NVPN_IDLE_CPU_SETTLE_SECONDS="${NVPN_RELEASE_GATE_IDLE_CPU_SETTLE_SECONDS:-${NVPN_IDLE_CPU_SETTLE_SECONDS:-15}}"
# The Android VPN fixture maintains the two production bootstrap adjacencies,
# unlike the foreground/UI idle gates. Keep a separate bound for that active
# encrypted overlay while retaining the packet/TUN correctness probe below.
# The shipped, nondebuggable foreground app has no active overlay work. Keep
# this independent of the background active-VPN allowance above so every exact
# Release candidate proves a full low-idle minute before artifact reuse.
ANDROID_RELEASE_FOREGROUND_IDLE_CPU_MAX_PERCENT="${NVPN_ANDROID_RELEASE_FOREGROUND_IDLE_CPU_MAX_PERCENT:-2}"
ANDROID_RELEASE_FOREGROUND_IDLE_CPU_SAMPLE_SECONDS="${NVPN_ANDROID_RELEASE_FOREGROUND_IDLE_CPU_SAMPLE_SECONDS:-60}"

MACOS_WG_EXIT_TIMEOUT_SECS="${NVPN_RELEASE_GATE_MACOS_WG_EXIT_TIMEOUT_SECS:-300}"
WINDOWS_WG_EXIT_TIMEOUT_SECS="${NVPN_RELEASE_GATE_WINDOWS_WG_EXIT_TIMEOUT_SECS:-1800}"
LINUX_GUI_SMOKE_TIMEOUT_SECS="${NVPN_RELEASE_GATE_LINUX_GUI_SMOKE_TIMEOUT_SECS:-1800}"
MACOS_GUI_SMOKE_TIMEOUT_SECS="${NVPN_RELEASE_GATE_MACOS_GUI_SMOKE_TIMEOUT_SECS:-900}"
WINDOWS_GUI_SMOKE_TIMEOUT_SECS="${NVPN_RELEASE_GATE_WINDOWS_GUI_SMOKE_TIMEOUT_SECS:-1800}"
DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS="${NVPN_RELEASE_GATE_DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS:-1800}"
DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS="${NVPN_RELEASE_GATE_DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS:-1800}"
DESKTOP_DNS_UI_TIMEOUT_SECS="${NVPN_RELEASE_GATE_DESKTOP_DNS_UI_TIMEOUT_SECS:-900}"
PAID_EXIT_SELLER_UI_TIMEOUT_SECS="${NVPN_RELEASE_GATE_PAID_EXIT_SELLER_UI_TIMEOUT_SECS:-900}"
DESKTOP_UNDERLAY_NETWORK_CHANGE_TIMEOUT_SECS="${NVPN_RELEASE_GATE_DESKTOP_UNDERLAY_NETWORK_CHANGE_TIMEOUT_SECS:-2400}"
ANDROID_LEGACY_REPLACEMENT_TIMEOUT_SECS="${NVPN_RELEASE_GATE_ANDROID_LEGACY_REPLACEMENT_TIMEOUT_SECS:-600}"
IOS_TUNNEL_IDLE_CPU_TIMEOUT_SECS="${NVPN_RELEASE_GATE_IOS_TUNNEL_IDLE_CPU_TIMEOUT_SECS:-360}"
MOBILE_WG_EXIT_TIMEOUT_SECS="${NVPN_RELEASE_GATE_MOBILE_WG_EXIT_TIMEOUT_SECS:-3600}"
MOBILE_JOIN_E2E_TIMEOUT_SECS="${NVPN_RELEASE_GATE_MOBILE_JOIN_E2E_TIMEOUT_SECS:-1800}"
LINUX_ARM64_CLI_TIMEOUT_SECS="${NVPN_RELEASE_GATE_LINUX_ARM64_CLI_TIMEOUT_SECS:-2400}"
RELEASE_GATE_TARGET_SECS="${NVPN_RELEASE_GATE_TARGET_SECS:-1800}"
RELEASE_GATE_STARTED_AT=""

release_cargo_config_args=()
release_cargo_config_backup=""
release_cargo_config_existed=0
release_cargo_config_path="$ROOT_DIR/.cargo/config.toml"
release_cargo_lock_args=(--locked)
release_cargo_lock_backup=""
release_cargo_wrapper_dir=""
release_fips_path=""
release_cargo_lock_original_sha256=""
release_cargo_manifest_original_sha256=""
HOST_LINUX_VM_BUNDLE_PATH_RECEIPT=""
WINDOWS_PLATFORM_PREPARATION_RECEIPT=""
WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT=""
MACOS_PLATFORM_PREPARATION_RECEIPT=""
LINUX_PLATFORM_PREPARATION_RECEIPT=""

write_platform_preparation_receipt() {
  local receipt="$1" platform="$2" temporary app_head app_tree
  [[ -n "$receipt" && -n "$platform" ]] || return 2
  app_head="$(git -C "$ROOT_DIR" rev-parse HEAD)"
  app_tree="$(git -C "$ROOT_DIR" rev-parse 'HEAD^{tree}')"
  assert_release_checkout_state \
    "$ROOT_DIR" "$app_head" "$app_tree" \
    "$platform platform preparation" || return 1
  temporary="${receipt}.tmp.$$"
  (
    umask 077
    printf '%s\t%s\t%s\n' "$platform" "$app_head" "$app_tree" >"$temporary"
  )
  mv -f "$temporary" "$receipt"
}

platform_preparation_receipt_valid() {
  local receipt="$1" expected_platform="$2"
  local platform app_head app_tree extra line_count
  [[ -f "$receipt" && ! -L "$receipt" ]] || return 1
  line_count="$(wc -l <"$receipt" | tr -d '[:space:]')"
  [[ "$line_count" == "1" ]] || return 1
  IFS=$'\t' read -r platform app_head app_tree extra <"$receipt"
  [[ "$platform" == "$expected_platform" \
    && -z "$extra" \
    && "$app_head" == "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
    && "$app_tree" == "$(git -C "$ROOT_DIR" rev-parse 'HEAD^{tree}')" ]]
}

restore_release_cargo_lock() {
  local cleanup_failed=0
  if [[ -n "$release_cargo_manifest_original_sha256" \
    && "$(release_file_sha256 "$ROOT_DIR/Cargo.toml")" \
      != "$release_cargo_manifest_original_sha256" ]]
  then
    echo "Release gate Cargo.toml changed during the local-FIPS session." >&2
    cleanup_failed=1
  fi
  if [[ -n "${NVPN_LOCAL_FIPS_SESSION_CARGO_LOCK_SHA256:-}" \
    && "$(release_file_sha256 "$ROOT_DIR/Cargo.lock")" \
      != "$NVPN_LOCAL_FIPS_SESSION_CARGO_LOCK_SHA256" ]]
  then
    echo "Release gate Cargo.lock changed after local-FIPS preparation." >&2
    cleanup_failed=1
  fi
  if [[ -n "$release_cargo_config_backup" ]]; then
    if [[ "$release_cargo_config_existed" == "1" ]]; then
      cp "$release_cargo_config_backup" "$release_cargo_config_path" \
        || cleanup_failed=1
    else
      rm -f "$release_cargo_config_path" || cleanup_failed=1
    fi
    rm -f "$release_cargo_config_backup" || cleanup_failed=1
    release_cargo_config_backup=""
  fi
  if [[ -n "$release_cargo_lock_backup" ]]; then
    cp "$release_cargo_lock_backup" "$ROOT_DIR/Cargo.lock" \
      || cleanup_failed=1
    rm -f "$release_cargo_lock_backup" || cleanup_failed=1
    release_cargo_lock_backup=""
  fi
  if [[ -n "$release_cargo_wrapper_dir" ]]; then
    rm -rf "$release_cargo_wrapper_dir" || cleanup_failed=1
    release_cargo_wrapper_dir=""
  fi
  if [[ -n "$release_cargo_manifest_original_sha256" \
    && "$(release_file_sha256 "$ROOT_DIR/Cargo.toml")" \
      != "$release_cargo_manifest_original_sha256" ]]
  then
    echo "Release gate failed to restore the original Cargo.toml." >&2
    cleanup_failed=1
  fi
  if [[ -n "$release_cargo_lock_original_sha256" \
    && "$(release_file_sha256 "$ROOT_DIR/Cargo.lock")" \
      != "$release_cargo_lock_original_sha256" ]]
  then
    echo "Release gate failed to restore the original Cargo.lock." >&2
    cleanup_failed=1
  fi
  unset NVPN_LOCAL_FIPS_PATCH_PRECONFIGURED
  unset NVPN_LOCAL_FIPS_SESSION_CARGO_TOML_SHA256
  unset NVPN_LOCAL_FIPS_SESSION_CARGO_LOCK_SHA256
  unset NVPN_LOCAL_FIPS_SESSION_FIPS_PATH_SHA256
  unset NVPN_LOCAL_FIPS_SESSION_FIPS_HEAD
  unset NVPN_LOCAL_FIPS_SESSION_FIPS_TREE
  return "$cleanup_failed"
}

install_release_cargo_wrapper() {
  if ((${#release_cargo_config_args[@]} == 0)) || [[ -n "$release_cargo_wrapper_dir" ]]; then
    return
  fi

  local real_cargo
  real_cargo="$(command -v cargo)"
  release_cargo_wrapper_dir="$(mktemp -d "${TMPDIR:-/tmp}/nvpn-release-gate-cargo.XXXXXX")"
  {
    printf '#!/usr/bin/env bash\n'
    printf 'if [[ -z "${NVPN_FIPS_REPO_PATH:-}" ]]; then\n'
    printf '  exec %q "$@"\n' "$real_cargo"
    printf 'fi\n'
    printf 'exec %q' "$real_cargo"
    printf ' %q' "${release_cargo_config_args[@]}"
    printf ' "$@"\n'
  } >"$release_cargo_wrapper_dir/cargo"
  chmod +x "$release_cargo_wrapper_dir/cargo"
  export PATH="$release_cargo_wrapper_dir:$PATH"
}

toml_string() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '"%s"' "$value"
}

install_release_cargo_config() {
  if ((${#release_cargo_config_args[@]} == 0)) || [[ -n "$release_cargo_config_backup" ]]; then
    return
  fi

  mkdir -p "$(dirname "$release_cargo_config_path")"
  release_cargo_config_backup="$(mktemp "${TMPDIR:-/tmp}/nvpn-release-gate-cargo-config.XXXXXX")"
  if [[ -f "$release_cargo_config_path" ]]; then
    release_cargo_config_existed=1
    cp "$release_cargo_config_path" "$release_cargo_config_backup"
  else
    release_cargo_config_existed=0
    : >"$release_cargo_config_backup"
  fi

  cat >"$release_cargo_config_path" <<EOF
[patch.crates-io]
nvpn-fips-core = { path = $(toml_string "$release_fips_path/crates/fips-core") }
nvpn-fips-endpoint = { path = $(toml_string "$release_fips_path/crates/fips-endpoint") }
nvpn-fips-identity = { path = $(toml_string "$release_fips_path/crates/fips-identity") }
EOF
  if [[ -f "$release_fips_path/vendor/mdns-sd/Cargo.toml" ]]; then
    printf 'nvpn-mdns-sd = { path = %s }\n' \
      "$(toml_string "$release_fips_path/vendor/mdns-sd")" \
      >>"$release_cargo_config_path"
  fi
}

prepare_release_cargo_config() {
  if [[ -z "${NVPN_FIPS_REPO_PATH:-}" ]]; then
    return
  fi

  local fips_path="$NVPN_FIPS_REPO_PATH"
  local fips_head fips_tree
  if [[ ! -d "$fips_path" ]]; then
    echo "NVPN_FIPS_REPO_PATH does not exist: $fips_path" >&2
    exit 2
  fi
  fips_path="$(cd "$fips_path" && pwd -P)"
  release_fips_path="$fips_path"
  release_cargo_lock_original_sha256="$(release_file_sha256 "$ROOT_DIR/Cargo.lock")"
  release_cargo_manifest_original_sha256="$(release_file_sha256 "$ROOT_DIR/Cargo.toml")"
  for crate in fips-core fips-endpoint fips-identity; do
    if [[ ! -f "$fips_path/crates/$crate/Cargo.toml" ]]; then
      echo "NVPN_FIPS_REPO_PATH is missing crates/$crate/Cargo.toml: $fips_path" >&2
      exit 2
    fi
  done
  fips_head="$(git -C "$fips_path" rev-parse HEAD)" || {
    echo "NVPN_FIPS_REPO_PATH must be an exact Git checkout." >&2
    exit 2
  }
  require_exact_release_fips_revision "$fips_head" || exit 2
  fips_tree="$(git -C "$fips_path" rev-parse 'HEAD^{tree}')" || exit 2
  [[ -z "$(git -C "$fips_path" status --porcelain --untracked-files=all)" ]] || {
    echo "Release gate refuses a dirty local FIPS checkout." >&2
    exit 2
  }
  export NVPN_LOCAL_FIPS_SESSION_FIPS_HEAD="$fips_head"
  export NVPN_LOCAL_FIPS_SESSION_FIPS_TREE="$fips_tree"
  export NVPN_LOCAL_FIPS_SESSION_FIPS_PATH_SHA256="$(
    printf '%s' "$fips_path" | shasum -a 256 | awk '{print tolower($1)}'
  )"

  release_cargo_config_args+=(
    --config "patch.crates-io.nvpn-fips-core.path=\"$fips_path/crates/fips-core\""
    --config "patch.crates-io.nvpn-fips-endpoint.path=\"$fips_path/crates/fips-endpoint\""
    --config "patch.crates-io.nvpn-fips-identity.path=\"$fips_path/crates/fips-identity\""
  )
  if [[ -f "$fips_path/vendor/mdns-sd/Cargo.toml" ]]; then
    release_cargo_config_args+=(
      --config "patch.crates-io.nvpn-mdns-sd.path=\"$fips_path/vendor/mdns-sd\""
    )
  fi
  echo "Using local FIPS crates from $fips_path"
  case "${NVPN_PATCH_LOCAL_FIPS:-1}" in
    1|true|TRUE|True|yes|YES|Yes|on|ON|On)
      export NVPN_PATCH_LOCAL_FIPS=1
      echo "Using local FIPS crates in Docker e2e builds."
      ;;
    *)
      cat >&2 <<EOF
NVPN_FIPS_REPO_PATH requires NVPN_PATCH_LOCAL_FIPS=1 during the release gate so
Docker e2e builds test the same local FIPS crates as host Cargo.
EOF
      exit 2
      ;;
  esac
  install_release_cargo_config
  install_release_cargo_wrapper
  # Child mobile builders inherit the immutable Cargo patch above. Tell their
  # standalone local-FIPS helper not to append/restore the shared root manifest
  # while the Android and iOS physical lanes run concurrently.
  export NVPN_LOCAL_FIPS_PATCH_PRECONFIGURED=1

  release_cargo_lock_backup="$(mktemp "${TMPDIR:-/tmp}/nvpn-release-gate-Cargo.lock.XXXXXX")"
  cp "$ROOT_DIR/Cargo.lock" "$release_cargo_lock_backup"
  if release_cargo metadata --locked --format-version=1 >/dev/null 2>/dev/null; then
    export NVPN_LOCAL_FIPS_SESSION_CARGO_TOML_SHA256="$release_cargo_manifest_original_sha256"
    export NVPN_LOCAL_FIPS_SESSION_CARGO_LOCK_SHA256="$(
      release_file_sha256 "$ROOT_DIR/Cargo.lock"
    )"
    echo "Local FIPS crates satisfy existing Cargo.lock; skipping temporary lock refresh."
    return
  fi

  echo "Preparing temporary Cargo.lock for local FIPS path patches."
  release_cargo metadata --format-version=1 >/dev/null
  if ! release_cargo metadata --offline --format-version=1 >/dev/null; then
    cat >&2 <<EOF
Local FIPS crates do not satisfy Cargo.lock after a temporary metadata refresh.
Publish/update the FIPS crate versions and update nvpn's dependency/lock before
running the release gate with NVPN_FIPS_REPO_PATH.
EOF
    exit 2
  fi
  release_cargo_lock_args=(--offline)
  export NVPN_LOCAL_FIPS_SESSION_CARGO_TOML_SHA256="$release_cargo_manifest_original_sha256"
  export NVPN_LOCAL_FIPS_SESSION_CARGO_LOCK_SHA256="$(
    release_file_sha256 "$ROOT_DIR/Cargo.lock"
  )"
  echo "Using offline Cargo resolution for local FIPS path patches."
}

run_local_fips_regression_tests() {
  if [[ -z "$release_fips_path" ]]; then
    return
  fi

  (
    cd "$release_fips_path"
    local -a substring_filters=(
      overlay_adverts
      update_peers
      test_reply_learned_moves_configured_static_direct_peer_when_session_degraded
      traversal_path_liveness_keeps_mobile_safe_floor
      poll_nostr_discovery_configured_only_drops_nonconfigured_handoff
      fresh_control_with_unreturned_endpoint_data_keeps_direct_without_fallback_peer
      outbound_fmp_send_does_not_refresh_direct_path_liveness
    )
    local substring_csv
    substring_csv="$(IFS=,; printf '%s' "${substring_filters[*]}")"
    release_gate_cargo_test_filter nvpn-fips-core "$substring_csv" \
      cargo test -p nvpn-fips-core --lib -- --nocapture "${substring_filters[@]}" \
      || return 1

    release_gate_cargo_test_filter nvpn-fips-core \
      "initiate_reply_learned_keeps_configured_transit_inside_fanout_budget,forward_reply_learned_keeps_configured_transit_inside_fanout_budget" \
      cargo test -p nvpn-fips-core --lib -- --exact --nocapture \
      proto::lookup::tests::initiate_reply_learned_keeps_configured_transit_inside_fanout_budget \
      proto::lookup::tests::forward_reply_learned_keeps_configured_transit_inside_fanout_budget \
      || return 1
  )
}

run_local_fips_websocket_timing_regression_gate() {
  if [[ -z "$release_fips_path" ]]; then
    return
  fi

  # This end-to-end regression has a strict transit deadline. Running it while
  # cold Docker and host builds compete for CPU turns machine saturation into
  # a false product failure, so preserve the deadline and measure it once the
  # build lanes have joined.
  (
    cd "$release_fips_path"
    release_gate_cargo_test_filter \
      nvpn-fips-core \
      persistent_two_seed_websocket_transit_survives_client_churn \
      cargo test -p nvpn-fips-core \
      --test public_websocket_transit \
      persistent_two_seed_websocket_transit_survives_client_churn \
      -- --exact --nocapture
  )
}

release_cargo() {
  if ((${#release_cargo_config_args[@]})); then
    cargo "${release_cargo_config_args[@]}" "$@"
  else
    cargo "$@"
  fi
}

release_gate_cargo_test_filter() (
  set -o pipefail
  local package="$1"
  local filters_csv="$2"
  shift 2
  local output filter
  local -a filters=()
  IFS=, read -r -a filters <<<"$filters_csv"
  output="$(mktemp "${TMPDIR:-/tmp}/nvpn-release-gate-test.XXXXXX")"
  if ! "$@" 2>&1 | tee "$output"; then
    rm -f "$output"
    return 1
  fi
  for filter in "${filters[@]}"; do
    if ! awk -v filter="$filter" '
        $1 == "test" && index($0, filter) > 0 && $NF == "ok" { found = 1 }
        END { exit(found ? 0 : 1) }
      ' "$output"
    then
      printf 'Release gate test selector matched no passing test: %s (%s)\n' \
        "$filter" "$package" >&2
      rm -f "$output"
      return 1
    fi
  done
  rm -f "$output"
)

release_cargo_test_filter() {
  local package="$1"
  shift
  local filters_csv
  filters_csv="$(IFS=,; printf '%s' "$*")"
  release_gate_cargo_test_filter "$package" "$filters_csv" \
    release_cargo test "${release_cargo_lock_args[@]}" -p "$package" -- --test-threads=1 "$@"
}

run_release_gate_candidate_preflight() {
  if ! command -v rg >/dev/null 2>&1; then
    echo "Release gate requires ripgrep (rg) for source contract harnesses." >&2
    return 1
  fi
  node scripts/sync-versions.mjs --check
  ./scripts/check-source-file-lines.sh
  if [[ "$(uname -s)" == "Darwin" && -x scripts/test-ios-generated-project.sh ]]; then
    ./scripts/test-ios-generated-project.sh
  fi
  # Release harness defects are cheap to catch and catastrophically expensive
  # after an exact-candidate VM build or physical-device run has started.
  if bool_is_true "${NVPN_RELEASE_GATE_REQUIRE_COMPLETE:-0}"; then
    verify_production_ios_idle_cpu
    PRODUCTION_IOS_IDLE_CPU_VERIFIED=1
  fi
  # StartOS package errors must fail before compiling or preparing native apps.
  npm ci
  npm run check
  npm run build
  # Fail on cheap source-quality errors before any remote platform starts an
  # expensive exact-candidate build. These use the locked release graph and
  # are not repeated by the later full host validation lane.
  release_gate_checkpoint_run "Source quality" run_release_gate_source_quality
  # Regenerate package archives; generic source checkpoints do not bind artifacts.
  ./scripts/publish.sh --dry-run
}

run_release_gate_source_quality() {
  cargo fmt --check -p nvpn -p nostr-vpn-app-core -p nostr-vpn-core -p nostr-vpn-sim -p nostr-vpn-web -p nostr-vpn-wintun -p nostr-vpn-uniffi-bindgen
  # Workspace feature unification enables paid exits. Check the App Store
  # feature set separately before spending time on platform artifacts.
  cargo check --locked -p nostr-vpn-app-core --no-default-features --lib
  # Keep the application lint scope: vendored dependencies are now workspace
  # members for Cargo packaging, with their existing upstream test lint policy.
  cargo clippy --locked --workspace --exclude nvpn-cashu-service --exclude nvpn-cdk-spilman --all-targets --no-deps -- -D warnings
}

verify_retained_linux_arm64_cli_gate() {
  local output_dir="$1"
  local receipt="$output_dir/receipt.json"
  local archive="$output_dir/nvpn-aarch64-unknown-linux-musl.tar.gz"
  [[ -f "$receipt" && ! -L "$receipt" && -f "$archive" && ! -L "$archive" ]] || return 1
  node --input-type=module - "$ROOT_DIR" "$receipt" "$archive" <<'JS'
import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
const [root, receiptPath, archivePath] = process.argv.slice(2)
const { requireReceiptSource, sha256FileSync } = await import(
  pathToFileURL(`${root}/scripts/release-artifact-provenance-lib.mjs`)
)
const { readWorkspaceVersionTag, semverFromTag } = await import(
  pathToFileURL(`${root}/scripts/local-release-lib.mjs`)
)
const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'))
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
requireReceiptSource(receipt, {
  commit: git('rev-parse', 'HEAD'),
  tree: git('rev-parse', 'HEAD^{tree}'),
  candidateRoot: root,
  platform: 'linux',
  label: 'Retained Linux ARM64 CLI',
})
const appVersion = semverFromTag(readWorkspaceVersionTag(readFileSync(`${root}/Cargo.toml`, 'utf8')))
const archiveSha = sha256FileSync(archivePath)
const expected = {
  artifactType: 'exact native-smoked Linux ARM64 static CLI',
  architecture: 'aarch64',
  target: 'aarch64-unknown-linux-musl',
  shortVersion: `nvpn ${appVersion}`,
  nativeArchitectureVerified: true,
  nativeCliSmokePassed: true,
  nativeStatusSmokePassed: true,
  smokePassed: true,
  sourceClean: true,
  archiveSha256: archiveSha,
  nativeSmokeArchiveSha256: archiveSha,
}
for (const [key, value] of Object.entries(expected)) {
  if (receipt[key] !== value) throw new Error(`Retained Linux ARM64 CLI differs: ${key}`)
}
const expectedFipsVersion = process.env.NVPN_EXPECTED_FIPS_VERSION || ''
if (expectedFipsVersion && receipt.fipsVersion !== expectedFipsVersion) {
  throw new Error('Retained Linux ARM64 CLI differs: fipsVersion')
}
const expectedFipsSha = process.env.NVPN_EXPECTED_FIPS_GIT_SHA || ''
if (expectedFipsSha && !String(receipt.verboseVersion || '').includes(`rev ${expectedFipsSha.slice(0, 10)}`)) {
  throw new Error('Retained Linux ARM64 CLI differs: fipsGitSha')
}
JS
}

run_linux_arm64_cli_gate() {
  local output_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/linux-arm64-cli"
  local cache_dir="${NVPN_LINUX_ARM64_CLI_CACHE_DIR:-$ROOT_DIR/artifacts/linux-arm64-cli-cache}"
  if verify_retained_linux_arm64_cli_gate "$output_dir" >/dev/null 2>&1; then
    printf 'Reusing exact verified Linux ARM64 CLI archive: %s\n' "$output_dir"
    return 0
  fi
  if [[ "$cache_dir" != "$output_dir" ]] \
    && verify_retained_linux_arm64_cli_gate "$cache_dir" >/dev/null 2>&1
  then
    rm -rf "$output_dir"
    mkdir -p "$output_dir"
    cp -a "$cache_dir/." "$output_dir/"
    if verify_retained_linux_arm64_cli_gate "$output_dir" >/dev/null 2>&1; then
      printf 'Reusing exact verified Linux ARM64 CLI archive from cache: %s\n' "$cache_dir"
      return 0
    fi
  fi
  release_gate_run_with_timeout \
    "Linux ARM64 CLI cross-build and native smoke" \
    "$LINUX_ARM64_CLI_TIMEOUT_SECS" \
    "$ROOT_DIR/scripts/build-linux-arm64-cli-gate.sh" "$output_dir"
  if [[ "$cache_dir" != "$output_dir" ]] \
    && verify_retained_linux_arm64_cli_gate "$output_dir" >/dev/null 2>&1
  then
    rm -rf "$cache_dir"
    mkdir -p "$cache_dir"
    cp -a "$output_dir/." "$cache_dir/"
  fi
}

seal_release_gate_app_candidate() {
  local candidate_root app_sha app_tree configured_root
  candidate_root="$(cd "$ROOT_DIR" && pwd -P)" || return 1
  app_sha="$(git -C "$candidate_root" rev-parse HEAD)" || return 1
  app_tree="$(git -C "$candidate_root" rev-parse 'HEAD^{tree}')" || return 1

  if [[ -n "${NVPN_EXPECTED_APP_GIT_SHA:-}" \
    && "$NVPN_EXPECTED_APP_GIT_SHA" != "$app_sha" ]]
  then
    echo "Release gate app revision differs from NVPN_EXPECTED_APP_GIT_SHA." >&2
    return 1
  fi
  if [[ -n "${NVPN_EXPECTED_APP_GIT_TREE:-}" \
    && "$NVPN_EXPECTED_APP_GIT_TREE" != "$app_tree" ]]
  then
    echo "Release gate app tree differs from NVPN_EXPECTED_APP_GIT_TREE." >&2
    return 1
  fi
  if [[ -n "${NVPN_RELEASE_APP_REPO_PATH:-}" ]]; then
    configured_root="$(cd "$NVPN_RELEASE_APP_REPO_PATH" && pwd -P)" || {
      echo "Release gate could not resolve NVPN_RELEASE_APP_REPO_PATH." >&2
      return 1
    }
    [[ "$configured_root" == "$candidate_root" ]] || {
      echo "Release gate app path differs from its exact candidate checkout." >&2
      return 1
    }
  fi

  assert_release_checkout_state \
    "$candidate_root" "$app_sha" "$app_tree" "Release gate app candidate" \
    || return 1
  export NVPN_EXPECTED_APP_GIT_SHA="$app_sha"
  export NVPN_EXPECTED_APP_GIT_TREE="$app_tree"
  export NVPN_RELEASE_APP_REPO_PATH="$candidate_root"
}

ios_xcframework_reusable_for_frozen_archive() {
  local receipt="$ROOT_DIR/dist/ios/frozen/archive-receipt.json"
  [[ -f "$receipt" \
    && -f "$ROOT_DIR/ios/Frameworks/NostrVpnAppCore.xcframework/ios-arm64/libnostr_vpn_app_core.a" \
    && -f "$ROOT_DIR/ios/Frameworks/NostrVpnAppCore.xcframework/ios-arm64-simulator/libnostr_vpn_app_core.a" ]] || return 1
  node --input-type=module - "$ROOT_DIR" "$receipt" <<'JS' >/dev/null 2>&1
import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
const [root, receiptPath] = process.argv.slice(2)
const { proveUnchangedPlatformInputs } = await import(
  pathToFileURL(`${root}/scripts/release-component-source.mjs`)
)
const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'))
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
proveUnchangedPlatformInputs({
  candidateRoot: root,
  platform: 'ios',
  receiptCommit: receipt.appGitSha || receipt.app_git_sha || '',
  receiptTree: receipt.appGitTree || receipt.app_git_tree || '',
  candidateCommit: git('rev-parse', 'HEAD'),
  candidateTree: git('rev-parse', 'HEAD^{tree}'),
})
JS
}

run_release_gate_static_preflight() {
  if [[ "$(uname -s)" == "Darwin" ]]; then
    ./scripts/test-ios-rust-build-workspace.sh
    ./scripts/test-ios-file-share-storage.sh
    if ios_xcframework_reusable_for_frozen_archive; then
      echo "Reusing verified iOS XCFramework for unchanged frozen iOS inputs."
    else
      NVPN_IOS_RUST_PROFILE=release ./tools/run-ios xcframework
    fi
    ./scripts/test-ios-appstore-policy.sh
  else
    echo "Skipping iOS App Store binary-policy gate on this non-Apple host."
  fi
}

run_cli_e2e_checks() {
  ./scripts/e2e-manual-join-cli.sh
  ./scripts/e2e-update-cli.sh
}

run_rust_validation_lane() {
  export RUST_MIN_STACK="${RUST_MIN_STACK:-8388608}"
  release_gate_checkpoint_run "Rust regression checks" run_rust_regression_checks
  release_gate_checkpoint_run "CLI e2e checks" run_cli_e2e_checks
}

run_rust_regression_checks() {
  export RUST_TEST_THREADS="${RUST_TEST_THREADS:-2}"
  run_local_fips_regression_tests
  # Run non-mobile workspace crates with bounded concurrency to avoid timing
  # flakes during Wave 2 VM/Docker overlap, while keeping nostr-vpn-app-core
  # serialized. Exclude vendored upstream crates (matching cargo clippy).
  release_cargo test "${release_cargo_lock_args[@]}" --workspace \
    --exclude nostr-vpn-app-core \
    --exclude nvpn-cashu-service \
    --exclude nvpn-cdk-spilman
  release_cargo test "${release_cargo_lock_args[@]}" -p nostr-vpn-app-core -- \
    --test-threads=1 \
    --skip websocket_seed_router_routes_new_recipient_without_preconverged_roster_peer \
    --skip two_websocket_seed_routers_route_new_recipient_without_preconverged_roster_peer \
    --skip websocket_seed_router_retries_durable_join_receipt_after_first_route_failure \
    --skip websocket_seed_router_delivers_durable_join_receipt_after_tunnel_restart \
    --skip desktop_mobile_manual_join_desktop_admin_via_websocket_seed \
    --skip desktop_mobile_manual_join_mobile_admin_via_websocket_seed \
    --skip desktop_mobile_manual_join_desktop_admin_to_mobile_joiner \
    --skip desktop_mobile_manual_join_mobile_admin_to_desktop_joiner
  # Cross the desktop-daemon/mobile-tunnel boundary with each side acting as
  # admin once in one Cargo invocation.
  release_cargo_test_filter nostr-vpn-app-core \
    desktop_mobile_manual_join_desktop_admin_to_mobile_joiner \
    desktop_mobile_manual_join_mobile_admin_to_desktop_joiner
}

run_host_validation_lane() {
  release_gate_checkpoint_run "Host iOS static preflight" run_release_gate_static_preflight
  run_rust_validation_lane
}

run_android_static_validation_lane() {
  command -v gradle >/dev/null 2>&1 || {
    echo "Android static validation requires Gradle on PATH." >&2
    return 1
  }
  # Kotlin compilation, unit tests, and Android lint do not need to rebuild the
  # Rust shared library. Keep this lane independent from Cargo so it can overlap
  # the longer Rust validation lane without sharing build outputs.
  gradle -p android \
    "-Pkotlin.project.persistent.dir=$RELEASE_GATE_PARALLEL_LOG_DIR/android-kotlin-project" \
    :app:lintDebug \
    :app:testDebugUnitTest \
    -x buildRustArm64
}

windows_ssh_command() {
  local host="$1"
  WINDOWS_SSH_CMD=(ssh -o BatchMode=yes -o ConnectTimeout=5)
  if [[ -n "${NVPN_WINDOWS_SSH_PROXY_COMMAND:-}" ]]; then
    WINDOWS_SSH_CMD+=(-o "ProxyCommand=${NVPN_WINDOWS_SSH_PROXY_COMMAND}")
  elif [[ -n "${NVPN_WINDOWS_SSH_JUMP:-}" ]]; then
    WINDOWS_SSH_CMD+=(-J "$NVPN_WINDOWS_SSH_JUMP")
  fi
  WINDOWS_SSH_CMD+=("$host")
}

windows_vm_reachable() {
  local host="$1"
  [[ -n "$host" ]] || return 1
  windows_ssh_command "$host"
  "${WINDOWS_SSH_CMD[@]}" hostname >/dev/null 2>&1
}

windows_host_installer_receipt() {
  printf '%s\n' "${NVPN_WINDOWS_HOST_INSTALLER_RECEIPT_PATH:-$RELEASE_GATE_PARALLEL_LOG_DIR/windows-installer/installer-receipt.json}"
}

windows_host_source_fips_receipt() {
  printf '%s\n' "${NVPN_WINDOWS_HOST_SOURCE_FIPS_RECEIPT_PATH:-$RELEASE_GATE_PARALLEL_LOG_DIR/windows-installer/cratesio-source-receipt.json}"
}

windows_presealed_source_fips_receipt() {
  printf '%s\n' "$RELEASE_GATE_PARALLEL_LOG_DIR/windows-source/cratesio-source-receipt.json"
}

prepare_windows_source_fips_receipt() {
  local receipt temporary_receipt
  receipt="$(windows_presealed_source_fips_receipt)"
  temporary_receipt="$receipt.tmp.$$"
  mkdir -p "$(dirname "$receipt")"
  rm -f "$receipt" "$temporary_receipt"
  if ! node "$ROOT_DIR/scripts/release-source-verification.mjs" \
    windows-cratesio-source-receipt \
    "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
    "$(git -C "$ROOT_DIR" rev-parse 'HEAD^{tree}')" \
    "${NVPN_FIPS_REPO_PATH:?Windows source receipt requires NVPN_FIPS_REPO_PATH}" \
    "${NVPN_EXPECTED_FIPS_GIT_SHA:?Windows source receipt requires NVPN_EXPECTED_FIPS_GIT_SHA}" \
    "${NVPN_EXPECTED_FIPS_GIT_TREE:?Windows source receipt requires NVPN_EXPECTED_FIPS_GIT_TREE}" \
    "${NVPN_EXPECTED_FIPS_VERSION:?Windows source receipt requires NVPN_EXPECTED_FIPS_VERSION}" \
    >"$temporary_receipt"
  then
    rm -f "$temporary_receipt"
    return 1
  fi
  mv "$temporary_receipt" "$receipt"
  export NVPN_WINDOWS_PRESEALED_SOURCE_FIPS_RECEIPT_PATH="$receipt"
}

run_auto_windows_vm_app_smoke() {
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  if windows_vm_reachable "$host"; then
    release_gate_run_with_timeout "Windows VM app launch smoke" "$WINDOWS_GUI_SMOKE_TIMEOUT_SECS" \
      env NVPN_WINDOWS_INSTALLER_GATE_ARTIFACT_DIR="$RELEASE_GATE_PARALLEL_LOG_DIR/windows-installer" \
      NVPN_WINDOWS_PRESEALED_SOURCE_FIPS_RECEIPT_PATH="${NVPN_WINDOWS_PRESEALED_SOURCE_FIPS_RECEIPT_PATH:-}" \
      ./scripts/windows-vm-app-launch-smoke.sh "$host"
  else
    echo "Skipping Windows VM app launch smoke because ssh $host is unreachable."
  fi
}

run_auto_windows_vm_wireguard_exit_e2e() {
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  local installer_receipt source_fips_receipt
  installer_receipt="$(windows_host_installer_receipt)"
  source_fips_receipt="$(windows_host_source_fips_receipt)"
  if windows_vm_reachable "$host"; then
    release_gate_run_with_timeout "Windows WG exit e2e" "$WINDOWS_WG_EXIT_TIMEOUT_SECS" \
      env NVPN_WINDOWS_REQUIRE_WG_DIRECT_E2E=1 \
      NVPN_WINDOWS_HOST_INSTALLER_RECEIPT_PATH="$installer_receipt" \
      NVPN_WINDOWS_HOST_SOURCE_FIPS_RECEIPT_PATH="$source_fips_receipt" \
      ./scripts/windows-vm-wireguard-exit-e2e.sh "$host"
  else
    echo "Skipping Windows WG exit e2e because ssh $host is unreachable."
  fi
}

run_auto_windows_vm_manual_join_ui_e2e() {
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  if windows_vm_reachable "$host"; then
    release_gate_run_with_timeout "Windows manual-join UI e2e" \
      "$DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS" \
      ./scripts/windows-vm-manual-join-e2e.sh "$host"
  else
    echo "Skipping Windows manual-join UI e2e because ssh $host is unreachable."
  fi
}

run_auto_windows_vm_service_toggle_e2e() {
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  if windows_vm_reachable "$host"; then
    release_gate_run_with_timeout "Windows service-toggle UAC e2e" \
      "$DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS" \
      ./scripts/windows-vm-service-toggle-e2e.sh "$host"
  else
    echo "Skipping Windows service-toggle UAC e2e because ssh $host is unreachable."
  fi
}

release_gate_mode_disabled() {
  case "${1:-}" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off) return 0 ;;
    *) return 1 ;;
  esac
}

windows_platform_lane_requested() {
  ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_WINDOWS_WG_EXIT_E2E:-auto}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_WINDOWS_GUI_SMOKE:-auto}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_WINDOWS_MANUAL_JOIN_UI_E2E:-required}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_WINDOWS_DNS_UI_E2E:-required}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_WINDOWS_SERVICE_TOGGLE_E2E:-required}"
}

verify_retained_windows_installer_gate() {
  local host="$1"
  local gate_dir="${2:-$RELEASE_GATE_PARALLEL_LOG_DIR/windows-installer}"
  local receipt="$gate_dir/installer-receipt.json"
  local source_receipt="$gate_dir/cratesio-source-receipt.json"
  local prov_receipt="$gate_dir/cratesio-provenance-validation.json"
  [[ -f "$receipt" && ! -L "$receipt" \
    && -f "$source_receipt" && ! -L "$source_receipt" \
    && -f "$prov_receipt" && ! -L "$prov_receipt" ]] || return 1
  local expected_receipt_sha
  expected_receipt_sha="$(shasum -a 256 "$receipt" | awk '{print $1}')"
  node --input-type=module - "$ROOT_DIR" "$gate_dir" <<'JS' >/dev/null 2>&1 || return 1
import { existsSync, readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const [root, gateDir] = process.argv.slice(2)
const { sha256FileSync } = await import(pathToFileURL(`${root}/scripts/local-release-lib.mjs`))
const receipt = JSON.parse(readFileSync(join(gateDir, 'installer-receipt.json'), 'utf8').replace(/^\uFEFF/, ''))
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
const head = git('rev-parse', 'HEAD')
const tree = git('rev-parse', 'HEAD^{tree}')
if (
  receipt.receiptSchema !== 2
  || receipt.platform !== 'windows'
  || receipt.artifactType !== 'exact installed Windows Release setup'
  || receipt.appGitSha !== head
  || receipt.appGitTree !== tree
  || receipt.fipsGitSha !== (process.env.NVPN_EXPECTED_FIPS_GIT_SHA || '')
  || receipt.fipsGitTree !== (process.env.NVPN_EXPECTED_FIPS_GIT_TREE || '')
  || receipt.fipsVersion !== (process.env.NVPN_EXPECTED_FIPS_VERSION || '')
  || receipt.installerInstalledAndLaunched !== true
  || receipt.installedAppStayedAlive !== true
) {
  throw new Error('Windows installer receipt does not match exact candidate')
}
const installerPath = join(gateDir, receipt.installerName || '')
if (!receipt.installerName || !existsSync(installerPath)) {
  throw new Error('Windows installer binary missing')
}
if (sha256FileSync(installerPath) !== receipt.installerSha256) {
  throw new Error('Windows installer SHA-256 differs')
}
JS
  local guest_repo="${NVPN_WINDOWS_GUEST_REPO_PATH:-C:\\src\\nostr-vpn}"
  local guest_receipt="$guest_repo\\artifacts\\windows-installer-gate\\installer-receipt.json"
  local ps_script ps_encoded remote_sha
  ps_script="if (Test-Path -LiteralPath '$guest_receipt' -PathType Leaf) { (Get-FileHash -Algorithm SHA256 -LiteralPath '$guest_receipt').Hash.ToLowerInvariant() }"
  ps_encoded="$(printf '%s' "$ps_script" | iconv -t UTF-16LE | base64 | tr -d '\n')"
  windows_ssh_command "$host"
  remote_sha="$("${WINDOWS_SSH_CMD[@]}" powershell.exe -NoProfile -NonInteractive -EncodedCommand "$ps_encoded" 2>/dev/null | tr -d '\r\n')"
  [[ -n "$remote_sha" && "$remote_sha" == "$expected_receipt_sha" ]]
}

prepare_windows_platform_lane_sync() {
  WINDOWS_LANE_PRE_SYNCED=0
  WINDOWS_APP_LAUNCH_PRE_VERIFIED=0
  windows_platform_lane_requested || return 0

  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  if windows_vm_reachable "$host"; then
    NVPN_WINDOWS_FIPS_REPO_PATH="$release_fips_path" \
      NVPN_WINDOWS_GIT_SYNC_EXACT_APP_COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)" \
      ./scripts/windows-vm-git-sync.sh "$host"
    write_platform_preparation_receipt \
      "$WINDOWS_PLATFORM_PREPARATION_RECEIPT" windows
    WINDOWS_LANE_PRE_SYNCED=1
    local win_gate_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/windows-installer"
    local win_cache_dir="${NVPN_WINDOWS_INSTALLER_CACHE_DIR:-$ROOT_DIR/artifacts/windows-installer-cache}"
    if verify_retained_windows_installer_gate "$host" "$win_gate_dir"; then
      echo "Reusing exact verified Windows installer and launch smoke for unchanged candidate."
    elif [[ "$win_cache_dir" != "$win_gate_dir" ]] \
      && verify_retained_windows_installer_gate "$host" "$win_cache_dir"
    then
      rm -rf "$win_gate_dir"
      mkdir -p "$win_gate_dir"
      cp -a "$win_cache_dir/." "$win_gate_dir/"
      if verify_retained_windows_installer_gate "$host" "$win_gate_dir"; then
        echo "Reusing exact verified Windows installer and launch smoke from cache."
      else
        NVPN_WINDOWS_SKIP_GIT_SYNC=1 run_windows_app_launch_gate
      fi
    else
      # Overlap the remote Windows installer build and launch smoke with the
      # macOS and Linux preparation builds instead of idling the Windows VM.
      NVPN_WINDOWS_SKIP_GIT_SYNC=1 run_windows_app_launch_gate
    fi
    if [[ "$win_cache_dir" != "$win_gate_dir" ]] \
      && verify_retained_windows_installer_gate "$host" "$win_gate_dir"
    then
      rm -rf "$win_cache_dir"
      mkdir -p "$win_cache_dir"
      cp -a "$win_gate_dir/." "$win_cache_dir/"
    fi
    if [[ -n "${WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT:-}" ]]; then
      write_platform_preparation_receipt \
        "$WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT" windows-app-launch
    fi
    WINDOWS_APP_LAUNCH_PRE_VERIFIED=1
  fi
}

run_windows_wireguard_exit_gate() {
  local installer_receipt source_fips_receipt
  installer_receipt="$(windows_host_installer_receipt)"
  source_fips_receipt="$(windows_host_source_fips_receipt)"
  case "${NVPN_RELEASE_GATE_WINDOWS_WG_EXIT_E2E:-auto}" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Windows WG exit e2e because NVPN_RELEASE_GATE_WINDOWS_WG_EXIT_E2E=${NVPN_RELEASE_GATE_WINDOWS_WG_EXIT_E2E}"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|windows-vm|required)
      release_gate_run_with_timeout "Windows WG exit e2e" "$WINDOWS_WG_EXIT_TIMEOUT_SECS" \
        env NVPN_WINDOWS_REQUIRE_WG_DIRECT_E2E=1 \
        NVPN_WINDOWS_HOST_INSTALLER_RECEIPT_PATH="$installer_receipt" \
        NVPN_WINDOWS_HOST_SOURCE_FIPS_RECEIPT_PATH="$source_fips_receipt" \
        ./scripts/windows-vm-wireguard-exit-e2e.sh "${NVPN_WINDOWS_SSH_HOST:-}"
      ;;
    auto|AUTO|Auto|"")
      run_auto_windows_vm_wireguard_exit_e2e
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_WINDOWS_WG_EXIT_E2E=${NVPN_RELEASE_GATE_WINDOWS_WG_EXIT_E2E}" >&2
      return 2
      ;;
  esac
}

run_windows_app_launch_gate() {
  local mode="${NVPN_RELEASE_GATE_WINDOWS_GUI_SMOKE:-auto}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Windows app launch smoke because NVPN_RELEASE_GATE_WINDOWS_GUI_SMOKE=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|windows-vm)
      release_gate_run_with_timeout "Windows VM app launch smoke" "$WINDOWS_GUI_SMOKE_TIMEOUT_SECS" \
        env NVPN_WINDOWS_INSTALLER_GATE_ARTIFACT_DIR="$RELEASE_GATE_PARALLEL_LOG_DIR/windows-installer" \
        NVPN_WINDOWS_PRESEALED_SOURCE_FIPS_RECEIPT_PATH="${NVPN_WINDOWS_PRESEALED_SOURCE_FIPS_RECEIPT_PATH:-}" \
        ./scripts/windows-vm-app-launch-smoke.sh "${NVPN_WINDOWS_SSH_HOST:-}"
      ;;
    auto|AUTO|Auto|"")
      run_auto_windows_vm_app_smoke
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_WINDOWS_GUI_SMOKE=$mode" >&2
      return 2
      ;;
  esac
}

run_windows_manual_join_ui_gate() {
  local mode="${NVPN_RELEASE_GATE_WINDOWS_MANUAL_JOIN_UI_E2E:-required}"
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Windows manual-join UI e2e because NVPN_RELEASE_GATE_WINDOWS_MANUAL_JOIN_UI_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|windows-vm|required)
      windows_vm_reachable "$host" \
        || { echo "Required Windows manual-join UI VM is unreachable: $host" >&2; return 1; }
      release_gate_run_with_timeout "Windows manual-join UI e2e" \
        "$DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS" \
        ./scripts/windows-vm-manual-join-e2e.sh "$host"
      ;;
    auto|AUTO|Auto|"")
      run_auto_windows_vm_manual_join_ui_e2e
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_WINDOWS_MANUAL_JOIN_UI_E2E=$mode" >&2
      return 2
      ;;
  esac
}

run_windows_service_toggle_gate() {
  local mode="${NVPN_RELEASE_GATE_WINDOWS_SERVICE_TOGGLE_E2E:-required}"
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Windows service-toggle UAC e2e because NVPN_RELEASE_GATE_WINDOWS_SERVICE_TOGGLE_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|windows-vm|required)
      windows_vm_reachable "$host" \
        || { echo "Required Windows service-toggle VM is unreachable: $host" >&2; return 1; }
      release_gate_run_with_timeout "Windows service-toggle UAC e2e" \
        "$DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS" \
        ./scripts/windows-vm-service-toggle-e2e.sh "$host"
      ;;
    auto|AUTO|Auto|"")
      run_auto_windows_vm_service_toggle_e2e
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_WINDOWS_SERVICE_TOGGLE_E2E=$mode" >&2
      return 2
      ;;
  esac
}

run_windows_exit_dns_ui_gate() {
  local mode="${NVPN_RELEASE_GATE_WINDOWS_DNS_UI_E2E:-required}"
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  local artifact_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-dns-ui/windows"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Windows Exit DNS UI e2e because NVPN_RELEASE_GATE_WINDOWS_DNS_UI_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|windows-vm|required)
      windows_vm_reachable "$host" \
        || { echo "Required Windows Exit DNS UI VM is unreachable: $host" >&2; return 1; }
      release_gate_run_with_timeout "Windows Exit DNS UI save/relaunch/readback" \
        "$DESKTOP_DNS_UI_TIMEOUT_SECS" \
        env \
          NVPN_DESKTOP_DNS_UI_ARTIFACT_DIR="$artifact_dir" \
          ./scripts/windows-vm-exit-dns-ui-e2e.sh "$host"
      ;;
    auto|AUTO|Auto|"")
      if windows_vm_reachable "$host"; then
        release_gate_run_with_timeout "Windows Exit DNS UI save/relaunch/readback" \
          "$DESKTOP_DNS_UI_TIMEOUT_SECS" \
          env \
            NVPN_DESKTOP_DNS_UI_ARTIFACT_DIR="$artifact_dir" \
            ./scripts/windows-vm-exit-dns-ui-e2e.sh "$host"
      else
        echo "Skipping Windows Exit DNS UI e2e because its isolated VM is unreachable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_WINDOWS_DNS_UI_E2E=$mode" >&2
      return 2
      ;;
  esac
}

windows_underlay_gate_reachable() {
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  local hypervisor="${NVPN_DESKTOP_UNDERLAY_HYPERVISOR_SSH:-}"
  local vm="${NVPN_WINDOWS_UNDERLAY_VM_NAME:-${NVPN_WINDOWS_VM_NAME:-}}"
  [[ -n "$host" && -n "$hypervisor" && -n "$vm" ]] || return 1
  windows_vm_reachable "$host" || return 1
  ssh -o BatchMode=yes -o ConnectTimeout=5 "$hypervisor" \
    "virsh dominfo '$vm'" >/dev/null 2>&1
}

require_windows_underlay_gate() {
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  local hypervisor="${NVPN_DESKTOP_UNDERLAY_HYPERVISOR_SSH:-}"
  local vm="${NVPN_WINDOWS_UNDERLAY_VM_NAME:-${NVPN_WINDOWS_VM_NAME:-}}"
  [[ -n "$host" ]] || {
    echo "Required Windows underlay gate needs NVPN_WINDOWS_SSH_HOST." >&2
    return 1
  }
  [[ -n "$hypervisor" ]] || {
    echo "Required Windows underlay gate needs NVPN_DESKTOP_UNDERLAY_HYPERVISOR_SSH." >&2
    return 1
  }
  [[ -n "$vm" ]] || {
    echo "Required Windows underlay gate needs NVPN_WINDOWS_UNDERLAY_VM_NAME." >&2
    return 1
  }
  windows_underlay_gate_reachable || {
    echo "Required Windows underlay VM/hypervisor is unreachable." >&2
    return 1
  }
}

run_windows_underlay_network_change_gate() {
  local mode="${NVPN_RELEASE_GATE_WINDOWS_UNDERLAY_NETWORK_CHANGE_E2E:-auto}"
  local artifact_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-network/windows-artifacts"
  local receipt="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-network/windows.json"
  local installer_receipt source_fips_receipt installer_guest_repo
  local installer_guest_artifact_root exact_cli_path guest_installer_receipt
  installer_receipt="$(windows_host_installer_receipt)"
  source_fips_receipt="$(windows_host_source_fips_receipt)"
  installer_guest_repo="${NVPN_WINDOWS_GUEST_REPO_PATH:-C:\\src\\nostr-vpn}"
  installer_guest_artifact_root="${GUEST_ARTIFACT_ROOT:-C:\\src\\nostr-vpn\\artifacts}"
  exact_cli_path="${NVPN_WINDOWS_EXACT_CLI_PATH:-$installer_guest_repo\\windows\\NostrVpn.Windows\\bin\\Release\\net8.0-windows\\win-x64\\publish\\nvpn.exe}"
  guest_installer_receipt="${NVPN_WINDOWS_INSTALLER_RECEIPT_PATH:-$installer_guest_artifact_root\\windows-installer-gate\\installer-receipt.json}"
  local ran=0
  rm -rf "$artifact_dir"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Windows real underlay network-change e2e because NVPN_RELEASE_GATE_WINDOWS_UNDERLAY_NETWORK_CHANGE_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|required)
      require_windows_underlay_gate
      release_gate_run_with_timeout "Windows real underlay network-change and DNS e2e" \
        "$DESKTOP_UNDERLAY_NETWORK_CHANGE_TIMEOUT_SECS" \
        env NVPN_DESKTOP_UNDERLAY_ARTIFACT_DIR="$artifact_dir" \
        NVPN_WINDOWS_EXACT_CLI_PATH="$exact_cli_path" \
        NVPN_WINDOWS_INSTALLER_RECEIPT_PATH="$guest_installer_receipt" \
        NVPN_WINDOWS_HOST_INSTALLER_RECEIPT_PATH="$installer_receipt" \
        NVPN_WINDOWS_HOST_SOURCE_FIPS_RECEIPT_PATH="$source_fips_receipt" \
        ./scripts/windows-vm-desktop-underlay-change-e2e.sh
      ran=1
      ;;
    auto|AUTO|Auto|"")
      if windows_underlay_gate_reachable; then
        release_gate_run_with_timeout "Windows real underlay network-change and DNS e2e" \
          "$DESKTOP_UNDERLAY_NETWORK_CHANGE_TIMEOUT_SECS" \
          env NVPN_DESKTOP_UNDERLAY_ARTIFACT_DIR="$artifact_dir" \
          NVPN_WINDOWS_EXACT_CLI_PATH="$exact_cli_path" \
          NVPN_WINDOWS_INSTALLER_RECEIPT_PATH="$guest_installer_receipt" \
          NVPN_WINDOWS_HOST_INSTALLER_RECEIPT_PATH="$installer_receipt" \
          NVPN_WINDOWS_HOST_SOURCE_FIPS_RECEIPT_PATH="$source_fips_receipt" \
          ./scripts/windows-vm-desktop-underlay-change-e2e.sh
        ran=1
      else
        echo "Skipping Windows real underlay network-change e2e because its isolated VM/hypervisor is unavailable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_WINDOWS_UNDERLAY_NETWORK_CHANGE_E2E=$mode" >&2
      return 2
      ;;
  esac
  if [[ "$ran" -eq 1 ]]; then
    python3 "$ROOT_DIR/scripts/release-network-evidence.py" desktop \
      --platform windows \
      --artifact-dir "$artifact_dir" \
      --dns-ui-dir "$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-dns-ui/windows" \
      --app-git-sha "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
      --app-git-tree "$(git -C "$ROOT_DIR" rev-parse HEAD^{tree})" \
      --output "$receipt"
  fi
}

run_windows_platform_lane() {
  if [[ "${WINDOWS_LANE_PRE_SYNCED:-0}" != "1" ]]; then
    prepare_windows_platform_lane_sync
  fi
  if [[ "${WINDOWS_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_WINDOWS_SKIP_GIT_SYNC=1
  fi
  if [[ "${WINDOWS_APP_LAUNCH_PRE_VERIFIED:-0}" != "1" ]]; then
    run_windows_app_launch_gate
  fi
  run_windows_manual_join_ui_gate
  run_windows_exit_dns_ui_gate
  run_windows_service_toggle_gate
}

macos_vm_reachable() {
  [[ -n "${NVPN_MACOS_SSH_HOST:-}" ]] || return 1
  macos_vm_require_isolated_target "$NVPN_MACOS_SSH_HOST"
}

macos_platform_lane_requested() {
  ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_MACOS_MANUAL_JOIN_UI_E2E:-required}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_MACOS_DNS_UI_E2E:-required}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_MACOS_SERVICE_TOGGLE_E2E:-required}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E:-auto}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_MACOS_GUI_SMOKE:-auto}"
}

prepare_macos_platform_lane_sync() {
  MACOS_PLATFORM_LANE_PRE_SYNCED=0
  macos_platform_lane_requested || return 0
  if macos_vm_reachable; then
    local artifact_status=0
    if env NVPN_MACOS_RUST_PROFILE=release NVPN_MACOS_XCODE_CONFIGURATION=Release \
      NVPN_MACOS_RELEASE_ARTIFACT_ACTION=verify-only \
      ./scripts/macos-vm-release-mobile-join-e2e.sh \
        "${NVPN_MACOS_SSH_HOST:-}" >/dev/null 2>&1
    then
      echo "Reusing exact verified macOS VM release artifact for unchanged candidate."
    else
      env NVPN_MACOS_RUST_PROFILE=release NVPN_MACOS_XCODE_CONFIGURATION=Release \
        NVPN_MACOS_RELEASE_ARTIFACT_ACTION=prepare-only \
        ./scripts/macos-vm-release-mobile-join-e2e.sh \
          "${NVPN_MACOS_SSH_HOST:-}" \
        || artifact_status="$?"
      if [[ "$artifact_status" -ne 0 ]]; then
        return 1
      fi
    fi
    write_platform_preparation_receipt \
      "$MACOS_PLATFORM_PREPARATION_RECEIPT" macos
    MACOS_PLATFORM_LANE_PRE_SYNCED=1
    export NVPN_MACOS_IMPORTED_RELEASE_ARTIFACT_READY=1
  fi
}

run_macos_manual_join_ui_gate() {
  local mode="${NVPN_RELEASE_GATE_MACOS_MANUAL_JOIN_UI_E2E:-required}"
  if [[ "${MACOS_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_MACOS_SKIP_GIT_SYNC=1
  fi
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping macOS manual-join UI e2e because NVPN_RELEASE_GATE_MACOS_MANUAL_JOIN_UI_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|macos-vm|required)
      macos_vm_reachable \
        || { echo "Required macOS manual-join UI VM is unreachable." >&2; return 1; }
      release_gate_run_with_timeout "macOS manual-join UI e2e" \
        "$DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS" \
        ./scripts/macos-vm-manual-join-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
      ;;
    local)
      release_gate_run_with_timeout "macOS manual-join UI e2e" \
        "$DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS" \
        ./scripts/e2e-macos-manual-join-ui.sh
      ;;
    auto|AUTO|Auto|"")
      if macos_vm_reachable; then
        release_gate_run_with_timeout "macOS manual-join UI e2e" \
          "$DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS" \
          ./scripts/macos-vm-manual-join-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
      else
        echo "Skipping macOS manual-join UI e2e because its isolated VM is unreachable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MACOS_MANUAL_JOIN_UI_E2E=$mode" >&2
      return 2
      ;;
  esac
}

run_macos_service_toggle_gate() {
  local mode="${NVPN_RELEASE_GATE_MACOS_SERVICE_TOGGLE_E2E:-required}"
  if [[ "${MACOS_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_MACOS_SKIP_GIT_SYNC=1
  fi
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping macOS service-toggle Authorization e2e because NVPN_RELEASE_GATE_MACOS_SERVICE_TOGGLE_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|macos-vm|required)
      macos_vm_reachable \
        || { echo "Required macOS service-toggle VM is unreachable." >&2; return 1; }
      release_gate_run_with_timeout "macOS service-toggle Authorization e2e" \
        "$DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS" \
        ./scripts/macos-vm-service-toggle-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
      ;;
    auto|AUTO|Auto|"")
      if macos_vm_reachable; then
        release_gate_run_with_timeout "macOS service-toggle Authorization e2e" \
          "$DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS" \
          ./scripts/macos-vm-service-toggle-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
      else
        echo "Skipping macOS service-toggle Authorization e2e because its isolated VM is unreachable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MACOS_SERVICE_TOGGLE_E2E=$mode" >&2
      return 2
      ;;
  esac
}

run_macos_exit_dns_ui_gate() {
  local mode="${NVPN_RELEASE_GATE_MACOS_DNS_UI_E2E:-required}"
  local artifact_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-dns-ui/macos"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping macOS Exit DNS UI e2e because NVPN_RELEASE_GATE_MACOS_DNS_UI_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|macos-vm|required)
      macos_vm_reachable \
        || { echo "Required macOS Exit DNS UI VM is unreachable." >&2; return 1; }
      release_gate_run_with_timeout "macOS Exit DNS UI save/relaunch/readback" \
        "$DESKTOP_DNS_UI_TIMEOUT_SECS" \
        env NVPN_DESKTOP_DNS_UI_ARTIFACT_DIR="$artifact_dir" \
        ./scripts/macos-vm-release-exit-dns-ui-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
      ;;
    auto|AUTO|Auto|"")
      if macos_vm_reachable; then
        release_gate_run_with_timeout "macOS Exit DNS UI save/relaunch/readback" \
          "$DESKTOP_DNS_UI_TIMEOUT_SECS" \
          env NVPN_DESKTOP_DNS_UI_ARTIFACT_DIR="$artifact_dir" \
          ./scripts/macos-vm-release-exit-dns-ui-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
      else
        echo "Skipping macOS Exit DNS UI e2e because its isolated VM is unreachable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MACOS_DNS_UI_E2E=$mode" >&2
      return 2
      ;;
  esac
}

run_macos_platform_lane() {
  if [[ "${MACOS_PLATFORM_LANE_PRE_SYNCED:-0}" != "1" ]]; then
    prepare_macos_platform_lane_sync
  fi
  run_macos_manual_join_ui_gate
  run_macos_exit_dns_ui_gate
  run_macos_service_toggle_gate
}

ubuntu_ssh_command() {
  local host="$1"
  UBUNTU_SSH_CMD=(ssh -o BatchMode=yes -o ConnectTimeout=5)
  if [[ -n "${NVPN_UBUNTU_SSH_PROXY_COMMAND:-}" ]]; then
    UBUNTU_SSH_CMD+=(
      -o "ProxyCommand=${NVPN_UBUNTU_SSH_PROXY_COMMAND}"
    )
  elif [[ -n "${NVPN_UBUNTU_SSH_JUMP:-}" ]]; then
    UBUNTU_SSH_CMD+=(-J "$NVPN_UBUNTU_SSH_JUMP")
  fi
  UBUNTU_SSH_CMD+=("$host")
}

ubuntu_vm_reachable() {
  local host="${NVPN_UBUNTU_SSH_HOST:-}"
  [[ -n "$host" ]] || return 1
  ubuntu_ssh_command "$host"
  "${UBUNTU_SSH_CMD[@]}" hostname >/dev/null 2>&1
}

linux_platform_lane_requested() {
  ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_LINUX_MANUAL_JOIN_UI_E2E:-required}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_LINUX_DNS_UI_E2E:-required}" \
    || ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_LINUX_SERVICE_TOGGLE_E2E:-required}"
}

verify_retained_host_linux_vm_bundle() {
  node --input-type=module - "$ROOT_DIR" "$1" <<'JS'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
const [root, bundle] = process.argv.slice(2)
const { requireReceiptSource } = await import(pathToFileURL(`${root}/scripts/release-artifact-provenance-lib.mjs`))
const { readWorkspaceVersionTag, semverFromTag } = await import(pathToFileURL(`${root}/scripts/local-release-lib.mjs`))
const receipt = JSON.parse(readFileSync(`${bundle}/receipt.json`, 'utf8'))
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
const hash = path => createHash('sha256').update(readFileSync(`${root}/${path}`)).digest('hex')
requireReceiptSource(receipt, { commit: git('rev-parse', 'HEAD'), tree: git('rev-parse', 'HEAD^{tree}'),
  candidateRoot: root, platform: 'linux', label: 'Retained Linux release bundle' })
const expected = {
  appVersion: semverFromTag(readWorkspaceVersionTag(readFileSync(`${root}/Cargo.toml`, 'utf8'))),
  fipsGitSha: process.env.NVPN_EXPECTED_FIPS_GIT_SHA,
  fipsGitTree: process.env.NVPN_EXPECTED_FIPS_GIT_TREE,
  fipsVersion: process.env.NVPN_EXPECTED_FIPS_VERSION,
  builderMode: process.env.NVPN_HOST_LINUX_VM_BUILDER_MODE,
  sourceDateEpoch: Number(git('log', '-1', '--format=%ct', receipt.appGitSha)),
}
for (const [key, value] of Object.entries(expected)) {
  if (value === undefined || receipt[key] !== value) throw new Error(`Retained Linux bundle differs: ${key}`)
}
const lockTool = `${root}/scripts/verify-cargo-path-patch-lock.py`
const python = (...args) => execFileSync('python3', args, { cwd: root, encoding: 'utf8' }).trim()
const specs = python(lockTool, '--manifest-specs', process.env.NVPN_FIPS_REPO_PATH).split('\n')
python(lockTool, '--validate-specs', ...specs)
const rustToolchain = process.env.NVPN_HOST_LINUX_VM_RUST_TOOLCHAIN || '1.95.0'
execFileSync('python3', [`${root}/scripts/verify-host-linux-vm-bundle.py`, bundle, `${bundle}/receipt.json`,
  receipt.appGitSha, receipt.appGitTree, expected.appVersion,
  expected.fipsGitSha, expected.fipsGitTree, expected.fipsVersion,
  hash('Cargo.lock'), python(lockTool, '--expected-sha256', `${root}/Cargo.lock`, ...specs),
  hash('linux/Cargo.lock'), python(lockTool, '--expected-sha256', `${root}/linux/Cargo.lock`, ...specs),
  'x86_64-unknown-linux-gnu', expected.builderMode, rustToolchain,
  hash('Dockerfile.linux-vm-gate'), hash('scripts/build-host-linux-vm-bundle-in-container.sh'), ...specs],
  { cwd: root, stdio: 'inherit' })
JS
}

discover_retained_host_linux_vm_bundle() {
  local cache_root candidate
  cache_root="${NVPN_HOST_LINUX_VM_BUNDLE_CACHE_DIR:-$ROOT_DIR/artifacts/host-linux-vm-bundle}"
  [[ -d "$cache_root" ]] || return 1
  while IFS= read -r candidate; do
    [[ -d "$candidate" && ! -L "$candidate" && -f "$candidate/receipt.json" && ! -L "$candidate/receipt.json" ]] || continue
    if verify_retained_host_linux_vm_bundle "$candidate" >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done < <(ls -1dt "$cache_root"/* 2>/dev/null || true)
  return 1
}

prepare_host_linux_vm_bundle_and_record() {
  local bundle receipt temporary
  if [[ -z "${NVPN_HOST_LINUX_VM_BUILDER_MODE:-}" \
    && -n "${NVPN_UBUNTU_SSH_HOST:-}" ]]
  then
    export NVPN_HOST_LINUX_VM_BUILDER_MODE=remote-native
    export NVPN_HOST_LINUX_VM_NATIVE_BUILDER_HOST="${NVPN_HOST_LINUX_VM_NATIVE_BUILDER_HOST:-$NVPN_UBUNTU_SSH_HOST}"
    if [[ "$NVPN_HOST_LINUX_VM_NATIVE_BUILDER_HOST" == "$NVPN_UBUNTU_SSH_HOST" \
      && -z "${NVPN_HOST_LINUX_VM_NATIVE_BUILDER_PROXY_COMMAND:-}" \
      && -z "${NVPN_HOST_LINUX_VM_NATIVE_BUILDER_JUMP:-}" ]]
    then
      export NVPN_HOST_LINUX_VM_NATIVE_BUILDER_PROXY_COMMAND="${NVPN_HOST_LINUX_VM_NATIVE_BUILDER_PROXY_COMMAND:-${NVPN_UBUNTU_SSH_PROXY_COMMAND:-}}"
      export NVPN_HOST_LINUX_VM_NATIVE_BUILDER_JUMP="${NVPN_HOST_LINUX_VM_NATIVE_BUILDER_JUMP:-${NVPN_UBUNTU_SSH_JUMP:-}}"
    fi
  fi
  if [[ -n "${NVPN_HOST_LINUX_VM_BUNDLE_DIR:-}" ]]; then
    bundle="$NVPN_HOST_LINUX_VM_BUNDLE_DIR"
    verify_retained_host_linux_vm_bundle "$bundle" >&2
  elif bundle="$(discover_retained_host_linux_vm_bundle)"; then
    printf 'Reusing exact verified Linux host bundle: %s\n' "$bundle" >&2
  else
    bundle="$(./scripts/prepare-host-linux-vm-bundle.sh)"
  fi
  [[ "$bundle" == /* && -d "$bundle" && ! -L "$bundle" ]] \
    || { echo "Host Linux VM bundle builder returned an invalid path." >&2; return 1; }
  NVPN_HOST_LINUX_VM_BUNDLE_DIR="$bundle"
  export NVPN_HOST_LINUX_VM_BUNDLE_DIR

  receipt="${HOST_LINUX_VM_BUNDLE_PATH_RECEIPT:-}"
  [[ -n "$receipt" ]] || return 0
  temporary="${receipt}.tmp.$$"
  (
    umask 077
    printf '%s\n' "$bundle" >"$temporary"
  )
  mv -f "$temporary" "$receipt"
}

load_host_linux_vm_bundle_path_receipt() {
  local receipt="${HOST_LINUX_VM_BUNDLE_PATH_RECEIPT:-}"
  local bundle line_count
  [[ -n "$receipt" && -f "$receipt" && ! -L "$receipt" ]] \
    || { echo "Host Linux VM bundle path receipt is missing." >&2; return 1; }
  line_count="$(wc -l <"$receipt" | tr -d '[:space:]')"
  [[ "$line_count" == "1" ]] \
    || { echo "Host Linux VM bundle path receipt is invalid." >&2; return 1; }
  IFS= read -r bundle <"$receipt"
  [[ "$bundle" == /* && -d "$bundle" && ! -L "$bundle" ]] \
    || { echo "Host Linux VM bundle path receipt is invalid." >&2; return 1; }
  NVPN_HOST_LINUX_VM_BUNDLE_DIR="$bundle"
  export NVPN_HOST_LINUX_VM_BUNDLE_DIR
}

run_ubuntu_vm_linux_clippy_and_gtk_check() {
  local host="${NVPN_UBUNTU_SSH_HOST:-}"
  local guest_repo="${NVPN_UBUNTU_GUEST_SRC_ROOT:-src}/nostr-vpn-release-gate"
  [[ -n "$host" ]] || return 0
  ubuntu_ssh_command "$host"
  "${UBUNTU_SSH_CMD[@]}" bash -s -- "$guest_repo" <<'REMOTE'
set -euo pipefail
repo="$1"
cd "$repo"
if ! command -v cargo >/dev/null 2>&1 || ! cargo clippy --version >/dev/null 2>&1; then
  exit 0
fi
if ! cargo metadata --locked --no-deps --format-version 1 >/dev/null 2>&1; then
  exit 0
fi
cargo clippy --locked --workspace \
  --exclude nvpn-cashu-service --exclude nvpn-cdk-spilman \
  --all-targets --no-deps -- -D warnings
( cd linux && cargo check --locked )
REMOTE
}

prepare_linux_platform_lane_sync() {
  LINUX_PLATFORM_LANE_PRE_SYNCED=0
  linux_platform_lane_requested || return 0
  if ubuntu_vm_reachable; then
    ./scripts/ubuntu-vm-git-sync.sh \
      "${NVPN_UBUNTU_SSH_HOST:-}"
    release_gate_checkpoint_run \
      "Linux Clippy and GTK check" \
      run_ubuntu_vm_linux_clippy_and_gtk_check
    local ROOT="$ROOT_DIR"
    local SSH_HOST="${NVPN_UBUNTU_SSH_HOST:-}"
    local GUEST_SRC_ROOT="${NVPN_UBUNTU_GUEST_SRC_ROOT:-src}"
    local GUEST_REPO="$GUEST_SRC_ROOT/nostr-vpn-release-gate"
    ubuntu_vm_recover_stale_imported_release_bundle
    prepare_host_linux_vm_bundle_and_record
    write_platform_preparation_receipt \
      "$LINUX_PLATFORM_PREPARATION_RECEIPT" linux
    LINUX_PLATFORM_LANE_PRE_SYNCED=1
  fi
}

run_linux_manual_join_ui_gate() {
  local mode="${NVPN_RELEASE_GATE_LINUX_MANUAL_JOIN_UI_E2E:-required}"
  local host="${NVPN_UBUNTU_SSH_HOST:-}"
  if [[ "${LINUX_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_UBUNTU_SKIP_GIT_SYNC=1
  fi
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Linux manual-join UI e2e because NVPN_RELEASE_GATE_LINUX_MANUAL_JOIN_UI_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|ubuntu-vm|required)
      ubuntu_vm_reachable \
        || { echo "Required Linux manual-join UI VM is unreachable: $host" >&2; return 1; }
      release_gate_run_with_timeout "Linux manual-join UI e2e" \
        "$DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS" \
        ./scripts/ubuntu-vm-manual-join-e2e.sh "$host"
      ;;
    auto|AUTO|Auto|"")
      if ubuntu_vm_reachable; then
        release_gate_run_with_timeout "Linux manual-join UI e2e" \
          "$DESKTOP_MANUAL_JOIN_UI_TIMEOUT_SECS" \
          ./scripts/ubuntu-vm-manual-join-e2e.sh "$host"
      else
        echo "Skipping Linux manual-join UI e2e because its isolated VM is unreachable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_LINUX_MANUAL_JOIN_UI_E2E=$mode" >&2
      return 2
      ;;
  esac
}

run_linux_exit_dns_ui_gate() {
  local mode="${NVPN_RELEASE_GATE_LINUX_DNS_UI_E2E:-required}"
  local host="${NVPN_UBUNTU_SSH_HOST:-}"
  local artifact_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-dns-ui/linux"
  if [[ "${LINUX_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_UBUNTU_SKIP_GIT_SYNC=1
  fi
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Linux Exit DNS UI e2e because NVPN_RELEASE_GATE_LINUX_DNS_UI_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|ubuntu-vm|required)
      ubuntu_vm_reachable \
        || { echo "Required Linux Exit DNS UI VM is unreachable: $host" >&2; return 1; }
      release_gate_run_with_timeout "Linux Exit DNS UI save/relaunch/readback" \
        "$DESKTOP_DNS_UI_TIMEOUT_SECS" \
        env NVPN_DESKTOP_DNS_UI_ARTIFACT_DIR="$artifact_dir" \
        ./scripts/ubuntu-vm-exit-dns-ui-e2e.sh "$host"
      ;;
    auto|AUTO|Auto|"")
      if ubuntu_vm_reachable; then
        release_gate_run_with_timeout "Linux Exit DNS UI save/relaunch/readback" \
          "$DESKTOP_DNS_UI_TIMEOUT_SECS" \
          env NVPN_DESKTOP_DNS_UI_ARTIFACT_DIR="$artifact_dir" \
          ./scripts/ubuntu-vm-exit-dns-ui-e2e.sh "$host"
      else
        echo "Skipping Linux Exit DNS UI e2e because its isolated VM is unreachable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_LINUX_DNS_UI_E2E=$mode" >&2
      return 2
      ;;
  esac
}

run_linux_service_toggle_gate() {
  local mode="${NVPN_RELEASE_GATE_LINUX_SERVICE_TOGGLE_E2E:-required}"
  local host="${NVPN_UBUNTU_SSH_HOST:-}"
  if [[ "${LINUX_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_UBUNTU_SKIP_GIT_SYNC=1
  fi
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Linux service-toggle PolicyKit e2e because NVPN_RELEASE_GATE_LINUX_SERVICE_TOGGLE_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|ubuntu-vm|required)
      ubuntu_vm_reachable \
        || { echo "Required Linux service-toggle VM is unreachable: $host" >&2; return 1; }
      release_gate_run_with_timeout "Linux service-toggle PolicyKit e2e" \
        "$DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS" \
        ./scripts/ubuntu-vm-service-toggle-e2e.sh "$host"
      ;;
    auto|AUTO|Auto|"")
      if ubuntu_vm_reachable; then
        release_gate_run_with_timeout "Linux service-toggle PolicyKit e2e" \
          "$DESKTOP_SERVICE_TOGGLE_TIMEOUT_SECS" \
          ./scripts/ubuntu-vm-service-toggle-e2e.sh "$host"
      else
        echo "Skipping Linux service-toggle PolicyKit e2e because its isolated VM is unreachable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_LINUX_SERVICE_TOGGLE_E2E=$mode" >&2
      return 2
      ;;
  esac
}

linux_underlay_gate_reachable() {
  local hypervisor="${NVPN_DESKTOP_UNDERLAY_HYPERVISOR_SSH:-}"
  local vm="${NVPN_LINUX_UNDERLAY_VM_NAME:-${NVPN_UBUNTU_VM_NAME:-}}"
  [[ -n "${NVPN_UBUNTU_SSH_HOST:-}" && -n "$hypervisor" && -n "$vm" ]] \
    || return 1
  ubuntu_vm_reachable || return 1
  ssh -o BatchMode=yes -o ConnectTimeout=5 "$hypervisor" \
    "virsh dominfo '$vm'" >/dev/null 2>&1
}

prepare_desktop_underlay_peer() {
  if ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_REQUIRE_COMPLETE:-0}" \
    || { ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_LINUX_UNDERLAY_NETWORK_CHANGE_E2E:-auto}" \
      && linux_underlay_gate_reachable; } \
    || { ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_WINDOWS_UNDERLAY_NETWORK_CHANGE_E2E:-auto}" \
      && windows_underlay_gate_reachable; }
  then
    release_gate_run_with_timeout "Host desktop underlay peer build" \
      "$DESKTOP_UNDERLAY_NETWORK_CHANGE_TIMEOUT_SECS" \
      ./scripts/prepare-macos-release-fips-peer.sh
  fi
}

require_linux_underlay_gate() {
  local hypervisor="${NVPN_DESKTOP_UNDERLAY_HYPERVISOR_SSH:-}"
  local vm="${NVPN_LINUX_UNDERLAY_VM_NAME:-${NVPN_UBUNTU_VM_NAME:-}}"
  [[ -n "${NVPN_UBUNTU_SSH_HOST:-}" ]] || {
    echo "Required Linux underlay gate needs NVPN_UBUNTU_SSH_HOST." >&2
    return 1
  }
  [[ -n "$hypervisor" ]] || {
    echo "Required Linux underlay gate needs NVPN_DESKTOP_UNDERLAY_HYPERVISOR_SSH." >&2
    return 1
  }
  [[ -n "$vm" ]] || {
    echo "Required Linux underlay gate needs NVPN_LINUX_UNDERLAY_VM_NAME." >&2
    return 1
  }
  linux_underlay_gate_reachable || {
    echo "Required Linux underlay VM/hypervisor is unreachable." >&2
    return 1
  }
}

run_linux_underlay_network_change_gate() {
  local mode="${NVPN_RELEASE_GATE_LINUX_UNDERLAY_NETWORK_CHANGE_E2E:-auto}"
  local artifact_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-network/linux-artifacts"
  local receipt="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-network/linux.json"
  local ran=0
  rm -rf "$artifact_dir"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Linux real underlay network-change e2e because NVPN_RELEASE_GATE_LINUX_UNDERLAY_NETWORK_CHANGE_E2E=$mode"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|required)
      require_linux_underlay_gate
      NVPN_RELEASE_GATE_TIMEOUT_KILL_AFTER_SECS=90 \
        release_gate_run_with_timeout "Linux real underlay network-change and DNS e2e" \
        "$DESKTOP_UNDERLAY_NETWORK_CHANGE_TIMEOUT_SECS" \
        env NVPN_LINUX_UNDERLAY_ARTIFACT_DIR="$artifact_dir" \
        ./scripts/linux-vm-desktop-underlay-change-e2e.sh
      ran=1
      ;;
    auto|AUTO|Auto|"")
      if linux_underlay_gate_reachable; then
        NVPN_RELEASE_GATE_TIMEOUT_KILL_AFTER_SECS=90 \
          release_gate_run_with_timeout "Linux real underlay network-change and DNS e2e" \
          "$DESKTOP_UNDERLAY_NETWORK_CHANGE_TIMEOUT_SECS" \
          env NVPN_LINUX_UNDERLAY_ARTIFACT_DIR="$artifact_dir" \
          ./scripts/linux-vm-desktop-underlay-change-e2e.sh
        ran=1
      else
        echo "Skipping Linux real underlay network-change e2e because its isolated VM/hypervisor is unavailable."
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_LINUX_UNDERLAY_NETWORK_CHANGE_E2E=$mode" >&2
      return 2
      ;;
  esac
  if [[ "$ran" -eq 1 ]]; then
    python3 "$ROOT_DIR/scripts/release-network-evidence.py" desktop \
      --platform linux \
      --artifact-dir "$artifact_dir" \
      --dns-ui-dir "$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-dns-ui/linux" \
      --app-git-sha "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
      --app-git-tree "$(git -C "$ROOT_DIR" rev-parse HEAD^{tree})" \
      --output "$receipt"
  fi
}

run_linux_platform_lane() {
  if [[ "${LINUX_PLATFORM_LANE_PRE_SYNCED:-0}" != "1" ]]; then
    prepare_linux_platform_lane_sync
  fi
  run_linux_manual_join_ui_gate
  run_linux_exit_dns_ui_gate
  release_gate_run_with_timeout "Linux paid-exit seller UI save/relaunch/readback" \
    "$PAID_EXIT_SELLER_UI_TIMEOUT_SECS" \
    env NVPN_PAID_EXIT_SELLER_UI_ARTIFACT_DIR="$RELEASE_GATE_PARALLEL_LOG_DIR/paid-exit-seller-ui/linux" \
    ./scripts/ubuntu-vm-paid-exit-seller-ui-e2e.sh "${NVPN_UBUNTU_SSH_HOST:-}"
  run_linux_service_toggle_gate
}

run_linux_exclusive_desktop_gates() {
  run_linux_underlay_network_change_gate
}

run_windows_exclusive_desktop_gates() {
  run_windows_wireguard_exit_gate
  run_windows_underlay_network_change_gate
}

run_macos_exclusive_desktop_gates() {
  run_wireguard_exit_platform_gates
}

run_macos_post_build_lane() {
  # Accessibility-driven UI, idle-CPU sampling, and route mutation all own the
  # same isolated VM. Keep them serial with each other and away from cold host
  # builds, while overlapping the independent Linux/Windows network proofs.
  if macos_platform_lane_requested; then
    run_macos_platform_lane
  fi
  run_macos_app_launch_smoke
  run_macos_exclusive_desktop_gates
}

release_gate_perf_output_dir() {
  if [[ -n "${NVPN_RELEASE_GATE_PERF_OUTPUT_DIR:-}" ]]; then
    printf '%s\n' "$NVPN_RELEASE_GATE_PERF_OUTPUT_DIR"
  elif [[ -n "${NVPN_PERF_OUTPUT_DIR:-}" ]]; then
    printf '%s\n' "$NVPN_PERF_OUTPUT_DIR"
  else
    printf '%s/artifacts/release-gate-nvpn-fips-perf-%s\n' \
      "$ROOT_DIR" "$(date -u +%Y%m%dT%H%M%SZ)"
  fi
}

run_wireguard_exit_platform_gates() {
  local artifact_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-network/macos-artifacts"
  local receipt="$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-network/macos.json"
  local ran=0
  rm -rf "$artifact_dir"
  if [[ "${MACOS_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_MACOS_SKIP_GIT_SYNC=1
  fi
  case "${NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E:-auto}" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping macOS WG exit e2e because NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E=${NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E}"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|macos-vm|required)
      macos_vm_reachable \
        || { echo "Required macOS WG exit VM is unreachable." >&2; return 1; }
      release_gate_run_with_timeout "macOS VM WG exit e2e" "$MACOS_WG_EXIT_TIMEOUT_SECS" \
        env NVPN_MACOS_NETWORK_ARTIFACT_DIR="$artifact_dir" \
        ./scripts/macos-vm-desktop-wireguard-exit-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
      ran=1
      ;;
    auto|AUTO|Auto|"")
      if macos_vm_reachable; then
        release_gate_run_with_timeout "macOS VM WG exit e2e" "$MACOS_WG_EXIT_TIMEOUT_SECS" \
          env NVPN_MACOS_NETWORK_ARTIFACT_DIR="$artifact_dir" \
          ./scripts/macos-vm-desktop-wireguard-exit-e2e.sh "${NVPN_MACOS_SSH_HOST:-}"
        ran=1
      else
        echo "Skipping macOS WG exit e2e because its isolated VM is unreachable."
      fi
      ;;
    local)
      echo "NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E=local is forbidden: release verification never mutates host routes." >&2
      return 2
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E=${NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E}" >&2
      return 2
      ;;
  esac
  if [[ "$ran" -eq 1 ]]; then
    python3 "$ROOT_DIR/scripts/release-network-evidence.py" desktop \
      --platform macos \
      --artifact-dir "$artifact_dir" \
      --dns-ui-dir "$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-dns-ui/macos/cases" \
      --artifact-receipt "${NVPN_RELEASE_JOIN_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-release-join}/macos/artifact.json" \
      --app-git-sha "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
      --app-git-tree "$(git -C "$ROOT_DIR" rev-parse HEAD^{tree})" \
      --output "$receipt"
  fi
}

run_macos_app_launch_smoke() {
  local macos_gui_smoke="${NVPN_RELEASE_GATE_MACOS_GUI_SMOKE:-auto}"
  if [[ "${MACOS_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]]; then
    export NVPN_MACOS_SKIP_GIT_SYNC=1
  fi
  case "$macos_gui_smoke" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping macOS app launch smoke because NVPN_RELEASE_GATE_MACOS_GUI_SMOKE=$macos_gui_smoke"
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|macos-vm|required)
      macos_vm_reachable \
        || { echo "Required macOS app launch VM is unreachable." >&2; return 1; }
      release_gate_run_with_timeout "macOS VM app launch smoke" "$MACOS_GUI_SMOKE_TIMEOUT_SECS" \
        ./scripts/macos-vm-desktop-app-launch-smoke.sh "${NVPN_MACOS_SSH_HOST:-}"
      ;;
    auto|AUTO|Auto|"")
      if macos_vm_reachable; then
        release_gate_run_with_timeout "macOS VM app launch smoke" "$MACOS_GUI_SMOKE_TIMEOUT_SECS" \
          ./scripts/macos-vm-desktop-app-launch-smoke.sh "${NVPN_MACOS_SSH_HOST:-}"
      else
        echo "Skipping macOS app launch smoke because its isolated VM is unreachable."
      fi
      ;;
    local)
      echo "NVPN_RELEASE_GATE_MACOS_GUI_SMOKE=local is forbidden: release verification never launches the app against host state." >&2
      return 2
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MACOS_GUI_SMOKE=$macos_gui_smoke" >&2
      return 2
      ;;
  esac
}

release_gate_has_physical_ios_device() {
  local requested="${NVPN_IOS_DEVICE:-${NVPN_IOS_DEVICE_ID:-}}"
  [[ "$(uname -s)" == "Darwin" ]] || return 1
  if [[ -n "$requested" ]]; then
    xcrun devicectl device info details \
      --device "$requested" \
      --timeout 5 \
      --quiet >/dev/null 2>&1
    return
  fi
  xcrun xcdevice list --timeout 5 2>/dev/null | python3 -c '
import json
import sys

devices = json.load(sys.stdin)
raise SystemExit(
    0 if any(
        item.get("available") is True
        and item.get("simulator") is False
        and item.get("platform") == "com.apple.platform.iphoneos"
        for item in devices
    ) else 1
)
'
}

verify_production_ios_idle_cpu() {
    local artifact_app_sha artifact_receipt
    # The measured app may have been qualified with an earlier XCTest plan.
    # Always verify the original measurement receipt against the app being released.
    artifact_receipt="${NVPN_IOS_PRODUCTION_IDLE_CPU_ARTIFACT_RECEIPT:-${NVPN_MOBILE_IOS_REUSE_RECEIPT:?Missing production artifact receipt}}"
    local -a exception_args=()
    if [[ -n "${NVPN_IOS_IDLE_CPU_RELEASE_EXCEPTION:-}" ]]; then
      exception_args=(--release-exception "$NVPN_IOS_IDLE_CPU_RELEASE_EXCEPTION"
        --release-commit "$NVPN_EXPECTED_APP_GIT_SHA"
        --release-version "$(package_version "$ROOT_DIR")")
    fi
    # A harness-only correction must not rebuild or relabel the signed app.
    # Prove its product inputs are unchanged, then validate CPU evidence
    # against the original artifact source and all original measurement bytes.
    artifact_app_sha="$(node --input-type=module - \
      "$ROOT_DIR" "$artifact_receipt" \
      "$NVPN_EXPECTED_APP_GIT_SHA" <<'JS'
import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
const [root, path, commit] = process.argv.slice(2)
const { requireReceiptSource } = await import(pathToFileURL(`${root}/scripts/release-artifact-provenance-lib.mjs`))
const receipt = JSON.parse(readFileSync(path, 'utf8'))
const tree = execFileSync('git', ['rev-parse', `${commit}^{tree}`], { cwd: root, encoding: 'utf8' }).trim()
requireReceiptSource(receipt, { commit, tree, candidateRoot: root, platform: 'ios', label: 'Production CPU artifact' })
console.log(receipt.appGitSha)
JS
    )" || return
    python3 "$ROOT_DIR/scripts/verify-ios-release-gate-cpu.py" \
      --receipt "${NVPN_IOS_PRODUCTION_IDLE_CPU_RECEIPT:?Missing signed production iOS CPU evidence}" \
      --artifact-receipt "$artifact_receipt" \
      --app "${NVPN_MOBILE_IOS_RELEASE_APP_PATH:?Missing production app}" \
      --app-git-sha "$artifact_app_sha" \
      --fips-git-sha "$NVPN_EXPECTED_FIPS_GIT_SHA" \
      ${exception_args[@]+"${exception_args[@]}"}
}

run_mobile_idle_cpu_gates() {
  if [[ -n "${NVPN_IOS_PRODUCTION_IDLE_CPU_RECEIPT:-}" ]]; then
    if [[ "${PRODUCTION_IOS_IDLE_CPU_VERIFIED:-0}" != "1" ]]; then
      verify_production_ios_idle_cpu || return
      PRODUCTION_IOS_IDLE_CPU_VERIFIED=1
    fi
    MOBILE_IOS_APP_READY=1
    return
  fi
  if bool_is_true "${NVPN_RELEASE_GATE_REQUIRE_COMPLETE:-0}"; then
    echo "Complete release requires signed production iOS CPU evidence." >&2
    return 1
  fi
  case "$NVPN_IDLE_CPU_GATE" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping mobile idle CPU gates because NVPN_IDLE_CPU_GATE=$NVPN_IDLE_CPU_GATE"
      return
      ;;
  esac

  # Android Release idle is sampled after the first real signed-app network
  # cycle. Simulator/debug idle runs belong to development smoke, not release.
  local ios_device="${NVPN_IOS_DEVICE:-${NVPN_IOS_DEVICE_ID:-}}"
  local ios_sample_seconds="${NVPN_IOS_PACKET_TUNNEL_IDLE_CPU_SAMPLE_SECONDS:-60}"
  python3 - "$ios_sample_seconds" <<'PY'
import math
import sys

seconds = float(sys.argv[1])
if not math.isfinite(seconds) or not 60 <= seconds <= 120:
    raise SystemExit("Release connected iOS CPU coverage requires 60–120 seconds")
PY
  local ios_smoke_command=(./scripts/mobile-ios-smoke.sh device)
  if [[ -n "$ios_device" ]]; then
    ios_smoke_command+=(--device "$ios_device")
  fi
  ios_smoke_command+=(--install --create-network --vpn-cycle)
  if release_gate_has_physical_ios_device || [[ -n "$ios_device" ]]; then
    release_gate_run_with_timeout "iOS packet tunnel idle CPU" "$IOS_TUNNEL_IDLE_CPU_TIMEOUT_SECS" \
      env \
        NVPN_IOS_RUST_PROFILE=release \
        NVPN_IOS_IDLE_CPU_MAX_PERCENT="${NVPN_IOS_PACKET_TUNNEL_IDLE_CPU_MAX_PERCENT:-$NVPN_IDLE_CPU_MAX_PERCENT}" \
        NVPN_IOS_IDLE_CPU_SETTLE_SECONDS="${NVPN_IOS_PACKET_TUNNEL_IDLE_CPU_SETTLE_SECONDS:-15}" \
        NVPN_IOS_IDLE_CPU_SAMPLE_SECONDS="$ios_sample_seconds" \
        NVPN_IOS_IDLE_CPU_ISOLATE_NETWORK=0 \
        "${ios_smoke_command[@]}"
    MOBILE_IOS_APP_READY=1
  else
    echo "Skipping iOS packet tunnel idle CPU gate because no physical device is online."
  fi
}

# A retained plan must be the sole plan generated in these exact products.
select_generated_ios_release_xctestrun_for_gate() {
  local selected
  selected="$(NVPN_MOBILE_IOS_RELEASE_XCTESTRUN= select_generated_ios_release_xctestrun "$@")" || return 1
  if [[ -n "${NVPN_MOBILE_IOS_RELEASE_XCTESTRUN:-}" && "$NVPN_MOBILE_IOS_RELEASE_XCTESTRUN" != "$selected" ]]; then
    echo "Retained XCTest plan differs from the generated plan" >&2
    return 1
  fi
  printf '%s\n' "$selected"
}

run_mobile_wireguard_exit_gates() {
  local mode="${NVPN_RELEASE_GATE_MOBILE_WG_EXIT_E2E:-auto}"
  local remote_native=0
  if [[ -n "${NVPN_MOBILE_WG_EXIT_FIXTURE_SSH_HOST:-}" \
    && "${NVPN_MOBILE_WG_EXIT_REMOTE_MODE:-native}" == "native" ]]
  then
    remote_native=1
  fi
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping mobile WireGuard exit e2e because NVPN_RELEASE_GATE_MOBILE_WG_EXIT_E2E=$mode"
      return
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|required)
      ;;
    auto|AUTO|Auto|"")
      if [[ "$(uname -s)" != "Darwin" ]] \
        || { [[ "$remote_native" -eq 0 ]] \
          && ! command -v docker >/dev/null 2>&1; } \
        || ! command -v wg >/dev/null 2>&1 \
        || ! command -v adb >/dev/null 2>&1 \
        || ! adb devices 2>/dev/null | awk 'NR > 1 && $2 == "device" && $1 !~ /^emulator-/ { found = 1 } END { exit !found }' \
        || ! release_gate_has_physical_ios_device
      then
        echo "Skipping mobile WireGuard exit e2e because both physical mobile devices and the local fixture tools are not available."
        return
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MOBILE_WG_EXIT_E2E=$mode" >&2
      exit 2
      ;;
  esac

  local evidence_dir android_artifact_dir ios_artifact_dir
  evidence_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/mobile-network"
  android_artifact_dir="$evidence_dir/android-wireguard-dns-artifacts"
  ios_artifact_dir="$evidence_dir/ios-wireguard-dns-artifacts"
  rm -rf "$android_artifact_dir" "$ios_artifact_dir"
  mkdir -p "$android_artifact_dir" "$ios_artifact_dir"

  local image="${NVPN_MOBILE_WG_EXIT_IMAGE:-nostr-vpn-mobile-wireguard-exit-e2e}"
  local image_ready="${MOBILE_WG_EXIT_IMAGE_READY:-0}"
  if [[ "$remote_native" -eq 0 && "$image_ready" -eq 0 ]]; then
    docker build -q \
      -f "$ROOT_DIR/Dockerfile.mobile-wireguard-exit-e2e" \
      -t "$image" \
      "$ROOT_DIR" >/dev/null
    image_ready=1
    MOBILE_WG_EXIT_IMAGE_READY=1
  fi

  local port_base="$((53000 + $$ % 1000 * 2))"
  local -a android_cmd=(
    release_gate_run_with_timeout
    "Android physical WireGuard exit and DNS"
    "$MOBILE_WG_EXIT_TIMEOUT_SECS"
    env NVPN_IDLE_CPU_GATE="$NVPN_IDLE_CPU_GATE"
      NVPN_MOBILE_WG_EXIT_DIRECT_HOST=example.com
      NVPN_MOBILE_WG_EXIT_DIRECT_URL=https://example.com/
      NVPN_MOBILE_WG_EXIT_DNS_CASES=automatic-profile,cloudflare-doh,quad9-doh,custom-doh,through-exit
      NVPN_MOBILE_WG_EXIT_EXPECTED_SOURCE_IP=
      NVPN_MOBILE_WG_EXIT_LIFECYCLE_GATE=0
      NVPN_MOBILE_WG_EXIT_RELEASE_BLACKBOX=1
      NVPN_MOBILE_WG_EXIT_SOURCE_IP_URL=https://api.ipify.org
      NVPN_MOBILE_WG_EXIT_IMAGE_READY="$image_ready"
      NVPN_MOBILE_WG_EXIT_IMAGE="$image"
      NVPN_MOBILE_WG_EXIT_REUSE_ANDROID_BUILD="${NVPN_MOBILE_WG_EXIT_REUSE_ANDROID_BUILD:-0}"
      NVPN_MOBILE_WG_EXIT_CONTAINER="nostr-vpn-mobile-wg-release-android-$$"
      NVPN_MOBILE_WG_EXIT_HOST_PORT="$port_base"
      NVPN_MOBILE_WG_EXIT_SERVER_IP=10.99.77.1
      NVPN_MOBILE_WG_EXIT_CLIENT_IP=10.99.77.2
      NVPN_MOBILE_WG_EXIT_THROUGH_DNS_IP=10.99.77.53
      NVPN_MOBILE_WG_EXIT_HTTP_PROBE_PORT="$port_base"
      NVPN_ANDROID_DEBUG_RELEASE_SIGNING=1
      NVPN_ANDROID_IDLE_CPU_MAX_PERCENT="$ANDROID_RELEASE_FOREGROUND_IDLE_CPU_MAX_PERCENT"
      NVPN_ANDROID_IDLE_CPU_SAMPLE_SECONDS="$ANDROID_RELEASE_FOREGROUND_IDLE_CPU_SAMPLE_SECONDS"
      NVPN_ANDROID_IDLE_CPU_SETTLE_SECONDS="${NVPN_ANDROID_IDLE_CPU_SETTLE_SECONDS:-15}"
      NVPN_ANDROID_IDLE_CPU_OUTPUT="$evidence_dir/android-release-foreground-vpn-off-idle/idle-cpu.json"
      NVPN_MOBILE_WG_EXIT_INSTALL_ANDROID="$((1 - MOBILE_ANDROID_APP_READY))"
      NVPN_ANDROID_RESULT_DIR="$android_artifact_dir"
      NVPN_MOBILE_ANDROID_NETWORK_EVIDENCE_OUTPUT="$evidence_dir/android-wireguard-dns.json"
      ./scripts/mobile-wireguard-exit-e2e.sh android
  )

  if bool_is_true "${NVPN_MOBILE_WG_EXIT_REUSE_IOS_BUILD:-0}"; then
    # The reuse path verifies these against the installed runner before tests.
    # Retain them in this gate's evidence directory for subsequent radio tests.
    cp "${NVPN_MOBILE_IOS_RELEASE_RUNNER_RECEIPT:?Missing retained runner diagnostics}" \
      "$ios_artifact_dir/mobile-ios-release-runner-diagnostics.json"
    cp "${NVPN_MOBILE_IOS_INSTALLED_RUNNER_RECEIPT:?Missing retained runner install receipt}" \
      "$ios_artifact_dir/installed-runner-receipt.json"
  fi

  local -a ios_cmd=(
    release_gate_run_with_timeout
    "iOS physical WireGuard exit and DNS"
    "$MOBILE_WG_EXIT_TIMEOUT_SECS"
    env NVPN_IDLE_CPU_GATE=0
      NVPN_MOBILE_WG_EXIT_DIRECT_HOST=example.com
      NVPN_MOBILE_WG_EXIT_DIRECT_URL=https://example.com/
      NVPN_MOBILE_WG_EXIT_DNS_CASES=automatic-profile,cloudflare-doh,quad9-doh,custom-doh,through-exit
      NVPN_MOBILE_WG_EXIT_EXPECTED_SOURCE_IP=
      NVPN_MOBILE_WG_EXIT_LIFECYCLE_GATE=0
      NVPN_MOBILE_WG_EXIT_RELEASE_BLACKBOX=1
      NVPN_MOBILE_WG_EXIT_SOURCE_IP_URL=https://api.ipify.org
      NVPN_MOBILE_WG_EXIT_IMAGE_READY="$image_ready"
      NVPN_MOBILE_WG_EXIT_IMAGE="$image"
      NVPN_MOBILE_WG_EXIT_REUSE_IOS_BUILD="${NVPN_MOBILE_WG_EXIT_REUSE_IOS_BUILD:-0}"
      NVPN_MOBILE_WG_EXIT_CONTAINER="nostr-vpn-mobile-wg-release-ios-$$"
      NVPN_MOBILE_WG_EXIT_HOST_PORT="$((port_base + 1))"
      NVPN_MOBILE_WG_EXIT_SERVER_IP=10.99.78.1
      NVPN_MOBILE_WG_EXIT_CLIENT_IP=10.99.78.2
      NVPN_MOBILE_WG_EXIT_THROUGH_DNS_IP=10.99.78.53
      NVPN_MOBILE_WG_EXIT_HTTP_PROBE_PORT="$((port_base + 1))"
      NVPN_MOBILE_WG_EXIT_INSTALL_IOS="${NVPN_MOBILE_WG_EXIT_INSTALL_IOS:-1}"
      NVPN_MOBILE_WG_EXIT_IOS_UI_RESULT_DIR="$ios_artifact_dir"
      NVPN_MOBILE_IOS_NETWORK_EVIDENCE_OUTPUT="$evidence_dir/ios-wireguard-dns.json"
      ./scripts/mobile-wireguard-exit-e2e.sh ios
  )

  # Two concurrent local Docker Desktop WireGuard exit containers can exhaust
  # gvisor's forwarder ports (EADDRNOTAVAIL). Serialize locally while still
  # running both phones independently; keep remote native Linux fixtures parallel.
  local mobile_status=0
  if [[ "$remote_native" -eq 1 ]]; then
    local lanes=()
    release_gate_parallel_start "Android physical WireGuard exit and DNS" "${android_cmd[@]}"
    lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
    release_gate_parallel_start "iOS physical WireGuard exit and DNS" "${ios_cmd[@]}"
    lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
    local lane
    for lane in "${lanes[@]}"; do
      release_gate_parallel_wait "$lane" || mobile_status=$?
    done
  else
    release_gate_parallel_start "Android physical WireGuard exit and DNS" "${android_cmd[@]}"
    release_gate_parallel_wait "$RELEASE_GATE_PARALLEL_LAST_INDEX" || mobile_status=$?
    release_gate_parallel_start "iOS physical WireGuard exit and DNS" "${ios_cmd[@]}"
    release_gate_parallel_wait "$RELEASE_GATE_PARALLEL_LAST_INDEX" || mobile_status=$?
  fi
  ((mobile_status == 0)) || return "$mobile_status"
  MOBILE_ANDROID_APP_READY=1
  MOBILE_IOS_APP_READY=1
}

verify_paid_exit_seller_ui_gates() {
  local app_sha app_tree output
  app_sha="$(git -C "$ROOT_DIR" rev-parse HEAD)"
  app_tree="$(git -C "$ROOT_DIR" rev-parse 'HEAD^{tree}')"
  output="$RELEASE_GATE_PARALLEL_LOG_DIR/paid-exit-seller-ui/summary.json"
  node "$ROOT_DIR/scripts/verify-paid-exit-seller-ui-receipts.mjs" \
    --app-git-sha "$app_sha" \
    --app-git-tree "$app_tree" \
    --output "$output" \
    "linux=$RELEASE_GATE_PARALLEL_LOG_DIR/paid-exit-seller-ui/linux/receipt.json" \
    "macos=$RELEASE_GATE_PARALLEL_LOG_DIR/desktop-dns-ui/macos/cases/paid-exit-seller.json"
}

run_mobile_underlay_change_gates() {
  local mode="${NVPN_RELEASE_GATE_MOBILE_UNDERLAY_E2E:-auto}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping physical mobile underlay-change e2e because NVPN_RELEASE_GATE_MOBILE_UNDERLAY_E2E=$mode"
      return
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|required)
      ;;
    auto|AUTO|Auto|"")
      if [[ -z "${NVPN_MOBILE_WG_EXIT_HOST_IP:-}" ]]; then
        echo "Skipping physical mobile Wi-Fi radio off/on e2e because its reachable fixture address is not configured."
        return
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MOBILE_UNDERLAY_E2E=$mode" >&2
      return 2
      ;;
  esac
  local remote_native=0
  if [[ -n "${NVPN_MOBILE_WG_EXIT_FIXTURE_SSH_HOST:-}" \
    && "${NVPN_MOBILE_WG_EXIT_REMOTE_MODE:-native}" == "native" ]]
  then
    remote_native=1
  fi
  if [[ "$(uname -s)" != "Darwin" ]] \
    || ! command -v wg >/dev/null 2>&1 \
    || ! command -v adb >/dev/null 2>&1 \
    || ! adb devices 2>/dev/null | awk '
      NR > 1 && $2 == "device" && $1 !~ /^emulator-/ { found = 1 }
      END { exit !found }
    ' \
    || ! release_gate_has_physical_ios_device
  then
    echo "Physical mobile underlay-change e2e requires both unlocked phones, WireGuard tools, and adb." >&2
    return 1
  fi
  if [[ "$remote_native" -eq 0 ]] && ! command -v docker >/dev/null 2>&1; then
    echo "Physical mobile underlay-change local/Docker fixture requires Docker." >&2
    return 1
  fi

  local evidence_dir android_artifact_dir ios_artifact_dir
  evidence_dir="$RELEASE_GATE_PARALLEL_LOG_DIR/mobile-network"
  android_artifact_dir="$evidence_dir/android-underlay-lifecycle-artifacts"
  ios_artifact_dir="$evidence_dir/ios-underlay-lifecycle-artifacts"
  rm -rf "$android_artifact_dir" "$ios_artifact_dir"
  mkdir -p "$android_artifact_dir" "$ios_artifact_dir"

  local image="${NVPN_MOBILE_WG_EXIT_IMAGE:-nostr-vpn-mobile-wireguard-exit-e2e}"
  local image_ready="${MOBILE_WG_EXIT_IMAGE_READY:-0}"
  if [[ "$remote_native" -eq 0 && "$image_ready" -eq 0 ]]; then
    docker build -q \
      -f "$ROOT_DIR/Dockerfile.mobile-wireguard-exit-e2e" \
      -t "$image" \
      "$ROOT_DIR" >/dev/null
    image_ready=1
    MOBILE_WG_EXIT_IMAGE_READY=1
  fi
  local port_base="$((55000 + $$ % 500 * 2))"

  # Keep each phone's physical radio mutation isolated from every other phone
  # lane so cleanup always restores the original validated Wi-Fi.
  release_gate_run_with_timeout \
    "Android physical Wi-Fi radio off/on recovery" \
    "$MOBILE_WG_EXIT_TIMEOUT_SECS" \
    env NVPN_IDLE_CPU_GATE=0 \
      NVPN_ANDROID_LIFECYCLE_BACKGROUND_DWELL_SECS=10 \
      NVPN_ANDROID_LIFECYCLE_CYCLES=1 \
      NVPN_IOS_ACTIVE_TUNNEL_LIFECYCLE_CYCLES=1 \
      NVPN_IOS_RELEASE_NETWORK_BACKGROUND_DWELL_SECS=20 \
      NVPN_MOBILE_UNDERLAY_ASSOCIATION_TIMEOUT_SECS=30 \
      NVPN_MOBILE_UNDERLAY_RECOVERY_MAX_MS=4000 \
      NVPN_MOBILE_WG_EXIT_DIRECT_HOST=example.com \
      NVPN_MOBILE_WG_EXIT_DIRECT_URL=https://example.com/ \
      NVPN_MOBILE_WG_EXIT_DNS_CASES=automatic-profile \
      NVPN_MOBILE_WG_EXIT_EXPECTED_SOURCE_IP= \
      NVPN_MOBILE_WG_EXIT_LIFECYCLE_GATE=1 \
      NVPN_MOBILE_WG_EXIT_RELEASE_BLACKBOX=1 \
      NVPN_MOBILE_WG_EXIT_SOURCE_IP_URL=https://api.ipify.org \
      NVPN_MOBILE_WG_EXIT_UNDERLAY_CHANGE_GATE=1 \
      NVPN_MOBILE_WG_EXIT_IMAGE_READY="$image_ready" \
      NVPN_MOBILE_WG_EXIT_IMAGE="$image" \
      NVPN_MOBILE_WG_EXIT_CONTAINER="nostr-vpn-mobile-underlay-android-$$" \
      NVPN_MOBILE_WG_EXIT_HOST_PORT="$port_base" \
      NVPN_MOBILE_WG_EXIT_SERVER_IP=10.99.79.1 \
      NVPN_MOBILE_WG_EXIT_CLIENT_IP=10.99.79.2 \
      NVPN_MOBILE_WG_EXIT_THROUGH_DNS_IP=10.99.79.53 \
      NVPN_MOBILE_WG_EXIT_HTTP_PROBE_PORT="$port_base" \
      NVPN_ANDROID_DEBUG_RELEASE_SIGNING=1 \
      NVPN_MOBILE_WG_EXIT_REUSE_ANDROID_BUILD=1 \
      NVPN_MOBILE_WG_EXIT_INSTALL_ANDROID="$((1 - MOBILE_ANDROID_APP_READY))" \
      NVPN_ANDROID_RESULT_DIR="$android_artifact_dir" \
      NVPN_MOBILE_ANDROID_NETWORK_EVIDENCE_OUTPUT="$evidence_dir/android-underlay-lifecycle.json" \
      ./scripts/mobile-wireguard-exit-e2e.sh android
  MOBILE_ANDROID_APP_READY=1

  local ios_prepared_dir ios_derived_data ios_xctestrun ios_runner_tree
  ios_prepared_dir="$evidence_dir/ios-wireguard-dns-artifacts"
  ios_derived_data="${NVPN_MOBILE_IOS_RELEASE_DERIVED_DATA:-$ROOT_DIR/ios/.build/ReleaseNetworkDerivedData}"
  ios_xctestrun="$(select_generated_ios_release_xctestrun_for_gate \
    "$ios_derived_data/Build/Products" "iOS underlay artifact reuse")" || return 1
  ios_runner_tree="$(jq -er '.runnerBundleTreeSha256' \
    "$ios_prepared_dir/installed-runner-receipt.json")" || return 1

  release_gate_run_with_timeout \
    "iOS physical Wi-Fi radio off/on recovery" \
    "$MOBILE_WG_EXIT_TIMEOUT_SECS" \
    env NVPN_IDLE_CPU_GATE=0 \
      NVPN_ANDROID_LIFECYCLE_BACKGROUND_DWELL_SECS=10 \
      NVPN_ANDROID_LIFECYCLE_CYCLES=1 \
      NVPN_IOS_ACTIVE_TUNNEL_LIFECYCLE_CYCLES=1 \
      NVPN_IOS_RELEASE_NETWORK_BACKGROUND_DWELL_SECS=20 \
      NVPN_MOBILE_UNDERLAY_ASSOCIATION_TIMEOUT_SECS=30 \
      NVPN_MOBILE_UNDERLAY_RECOVERY_MAX_MS=4000 \
      NVPN_MOBILE_WG_EXIT_DIRECT_HOST=example.com \
      NVPN_MOBILE_WG_EXIT_DIRECT_URL=https://example.com/ \
      NVPN_MOBILE_WG_EXIT_DNS_CASES=automatic-profile \
      NVPN_MOBILE_WG_EXIT_EXPECTED_SOURCE_IP= \
      NVPN_MOBILE_WG_EXIT_LIFECYCLE_GATE=1 \
      NVPN_MOBILE_WG_EXIT_RELEASE_BLACKBOX=1 \
      NVPN_MOBILE_WG_EXIT_SOURCE_IP_URL=https://api.ipify.org \
      NVPN_MOBILE_WG_EXIT_UNDERLAY_CHANGE_GATE=1 \
      NVPN_MOBILE_WG_EXIT_IMAGE_READY="$image_ready" \
      NVPN_MOBILE_WG_EXIT_IMAGE="$image" \
      NVPN_MOBILE_WG_EXIT_CONTAINER="nostr-vpn-mobile-underlay-ios-$$" \
      NVPN_MOBILE_WG_EXIT_HOST_PORT="$((port_base + 1))" \
      NVPN_MOBILE_WG_EXIT_SERVER_IP=10.99.80.1 \
      NVPN_MOBILE_WG_EXIT_CLIENT_IP=10.99.80.2 \
      NVPN_MOBILE_WG_EXIT_THROUGH_DNS_IP=10.99.80.53 \
      NVPN_MOBILE_WG_EXIT_HTTP_PROBE_PORT="$((port_base + 1))" \
      NVPN_MOBILE_IOS_RELEASE_APP_PATH="$ROOT_DIR/dist/ios/frozen/release-testing-unpacked/Payload/Nostr VPN.app" \
      NVPN_MOBILE_IOS_RELEASE_DERIVED_DATA="$ios_derived_data" \
      NVPN_MOBILE_IOS_RELEASE_XCTESTRUN="$ios_xctestrun" \
      NVPN_MOBILE_IOS_REUSE_RECEIPT="$NVPN_MOBILE_IOS_RELEASE_RECEIPT" \
      NVPN_MOBILE_IOS_RELEASE_RUNNER_RECEIPT="$ios_prepared_dir/mobile-ios-release-runner-diagnostics.json" \
      NVPN_MOBILE_IOS_INSTALLED_RUNNER_RECEIPT="$ios_prepared_dir/installed-runner-receipt.json" \
      NVPN_MOBILE_IOS_RELEASE_RUNNER_TREE_SHA256="$ios_runner_tree" \
      NVPN_MOBILE_WG_EXIT_REUSE_IOS_BUILD=1 \
      NVPN_MOBILE_WG_EXIT_INSTALL_IOS="$((1 - MOBILE_IOS_APP_READY))" \
      NVPN_MOBILE_WG_EXIT_IOS_UI_RESULT_DIR="$ios_artifact_dir" \
      NVPN_MOBILE_IOS_NETWORK_EVIDENCE_OUTPUT="$evidence_dir/ios-underlay-lifecycle.json" \
      ./scripts/mobile-wireguard-exit-e2e.sh ios
  MOBILE_IOS_APP_READY=1
}

run_android_legacy_replacement_gate() {
  local mode="${NVPN_RELEASE_GATE_ANDROID_LEGACY_REPLACEMENT_E2E:-auto}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Android legacy-package replacement e2e because NVPN_RELEASE_GATE_ANDROID_LEGACY_REPLACEMENT_E2E=$mode"
      return
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On)
      ;;
    auto|AUTO|Auto|"")
      if ! command -v adb >/dev/null 2>&1 \
        || ! adb devices 2>/dev/null | awk '
          NR > 1 && $2 == "device" && $1 !~ /^emulator-/ { found = 1 }
          END { exit !found }
        '
      then
        echo "Skipping Android legacy-package replacement e2e because no physical device is online."
        return
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_ANDROID_LEGACY_REPLACEMENT_E2E=$mode" >&2
      return 2
      ;;
  esac

  release_gate_run_with_timeout \
    "Android legacy-package replacement e2e" \
    "$ANDROID_LEGACY_REPLACEMENT_TIMEOUT_SECS" \
    env NVPN_ANDROID_DEBUG_RELEASE_SIGNING=1 \
    NVPN_ANDROID_LEGACY_REUSE_CANONICAL_APK="$MOBILE_ANDROID_APP_READY" \
    NVPN_ANDROID_LEGACY_CANONICAL_APK="$ROOT_DIR/android/app/build/outputs/apk/release/app-release.apk" \
    NVPN_ANDROID_LEGACY_RESULT_DIR="$RELEASE_GATE_PARALLEL_LOG_DIR/mobile-network/android-replacement-artifacts" \
    ./scripts/mobile-android-legacy-replacement-e2e.sh
  MOBILE_ANDROID_APP_READY=1
}

mobile_join_retained_ios_runner_env() {
  MOBILE_JOIN_RETAINED_IOS_RUNNER_ENV=()
  local wg_ios_artifacts="$RELEASE_GATE_PARALLEL_LOG_DIR/mobile-network/ios-wireguard-dns-artifacts"
  if [[ -z "${NVPN_MOBILE_IOS_INSTALLED_RUNNER_RECEIPT:-}" \
    && -f "$wg_ios_artifacts/installed-runner-receipt.json" ]]
  then
    local wg_ios_derived_data="${NVPN_MOBILE_IOS_RELEASE_DERIVED_DATA:-$ROOT_DIR/ios/.build/ReleaseNetworkDerivedData}"
    local wg_ios_xctestrun
    if wg_ios_xctestrun="$(select_generated_ios_release_xctestrun_for_gate \
      "$wg_ios_derived_data/Build/Products" "Mobile join iOS runner reuse" 2>/dev/null)"
    then
      MOBILE_JOIN_RETAINED_IOS_RUNNER_ENV=(
        NVPN_MOBILE_IOS_RELEASE_DERIVED_DATA="$wg_ios_derived_data"
        NVPN_MOBILE_IOS_RELEASE_XCTESTRUN="$wg_ios_xctestrun"
        NVPN_MOBILE_IOS_INSTALLED_RUNNER_RECEIPT="$wg_ios_artifacts/installed-runner-receipt.json"
      )
    fi
  fi
}

run_mobile_join_e2e_gate() {
  local mode="${NVPN_RELEASE_GATE_MOBILE_JOIN_E2E:-required}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping signed Release cross-platform join e2e because NVPN_RELEASE_GATE_MOBILE_JOIN_E2E=$mode"
      return
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|required)
      [[ "$(uname -s)" == "Darwin" ]] \
        || { echo "Required signed Release join gate needs macOS/Xcode." >&2; return 1; }
      command -v adb >/dev/null 2>&1 \
        || { echo "Required signed Release join gate needs adb." >&2; return 1; }
      adb devices 2>/dev/null | awk \
        'NR > 1 && $2 == "device" && $1 !~ /^emulator-/ { found = 1 } END { exit !found }' \
        || { echo "Required signed Release join gate needs a physical Android phone." >&2; return 1; }
      release_gate_has_physical_ios_device \
        || { echo "Required signed Release join gate needs a physical iPhone." >&2; return 1; }
      macos_vm_reachable \
        || { echo "Required signed Release join gate needs the macOS VM." >&2; return 1; }
      ;;
    auto|AUTO|Auto|"")
      if [[ "$(uname -s)" != "Darwin" ]] \
        || ! command -v adb >/dev/null 2>&1 \
        || ! adb devices 2>/dev/null | awk 'NR > 1 && $2 == "device" && $1 !~ /^emulator-/ { found = 1 } END { exit !found }' \
        || ! release_gate_has_physical_ios_device \
        || ! macos_vm_reachable
      then
        echo "Skipping signed Release cross-platform join e2e because its phones or macOS VM are unavailable."
        return
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_MOBILE_JOIN_E2E=$mode" >&2
      exit 2
      ;;
  esac

  local android_result_dir android_receipt android_fips_metadata
  local ios_result_dir ios_derived_data ios_variant_derived_data ios_app ios_xctestrun ios_receipt
  local ios_production_receipt
  local ios_fips_metadata release_join_result_dir selected_android
  android_result_dir="${NVPN_ANDROID_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-android}"
  android_receipt="${NVPN_MOBILE_ANDROID_RELEASE_RECEIPT:-$android_result_dir/mobile-android-release-artifact.json}"
  android_fips_metadata="${NVPN_ANDROID_FIPS_METADATA_RECEIPT:-$ROOT_DIR/artifacts/mobile-android/fips-linkage.json}"
  ios_result_dir="${NVPN_MOBILE_WG_EXIT_IOS_UI_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-ios}"
  release_join_result_dir="${NVPN_RELEASE_JOIN_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-release-join}"
  ios_variant_derived_data="${NVPN_RELEASE_JOIN_IOS_VARIANT_DERIVED_DATA:-$release_join_result_dir/ios-derived-data}"
  ios_derived_data="${NVPN_MOBILE_IOS_RELEASE_DERIVED_DATA:-$ios_variant_derived_data}"
  ios_app="${NVPN_RELEASE_JOIN_IOS_VARIANT_APP_PATH:-$ios_variant_derived_data/Build/Products/Release-iphoneos/Nostr VPN.app}"
  ios_production_receipt="${NVPN_MOBILE_IOS_RELEASE_RECEIPT:-$ios_result_dir/mobile-ios-release-artifact.json}"
  ios_receipt="${NVPN_RELEASE_JOIN_IOS_VARIANT_RECEIPT:-$release_join_result_dir/ios-join-test-variant.json}"
  ios_fips_metadata="${NVPN_IOS_FIPS_METADATA_RECEIPT:-$ROOT_DIR/artifacts/mobile-ios/fips-linkage.json}"

  selected_android="$(
    select_physical_android_serial \
      "${ADB_BIN:-adb}" \
      "${NVPN_ANDROID_SERIAL:-${ANDROID_SERIAL:-}}"
  )" || return 1
  export NVPN_ANDROID_SERIAL="$selected_android"
  if [[ -z "${NVPN_EXPECTED_ANDROID_DEVICE_MODEL:-}" ]]; then
    NVPN_EXPECTED_ANDROID_DEVICE_MODEL="$(
      "${ADB_BIN:-adb}" -s "$selected_android" shell getprop ro.product.model \
        | tr -d '\r'
    )"
    export NVPN_EXPECTED_ANDROID_DEVICE_MODEL
  fi

  mobile_join_retained_ios_runner_env

  release_gate_run_with_timeout \
    "Build signed Release mobile join artifacts" \
    "$MOBILE_JOIN_E2E_TIMEOUT_SECS" \
    env \
    ${MOBILE_JOIN_RETAINED_IOS_RUNNER_ENV[@]+"${MOBILE_JOIN_RETAINED_IOS_RUNNER_ENV[@]}"} \
    NVPN_RELEASE_JOIN_BUILD_ONLY=1 \
    NVPN_RELEASE_JOIN_DESKTOP_MOBILE=0 \
    NVPN_RELEASE_JOIN_REUSE_ARTIFACTS=0 \
    NVPN_RELEASE_JOIN_IOS_PRODUCTION_RECEIPT="$ios_production_receipt" \
    node "$ROOT_DIR/scripts/ios-artifact-source.mjs" build-mobile-join

  ios_xctestrun="$(
    select_generated_ios_release_xctestrun_for_gate \
      "$ios_derived_data/Build/Products" \
      "Strict Release join reuse"
  )" || return 1

  release_gate_run_with_timeout \
    "Signed Release public-UI cross-platform join e2e" \
    "$MOBILE_JOIN_E2E_TIMEOUT_SECS" \
    env \
    NVPN_RELEASE_JOIN_DESKTOP_MOBILE=1 \
    NVPN_RELEASE_JOIN_REUSE_ARTIFACTS=1 \
    NVPN_RELEASE_JOIN_ANDROID_APK="$ROOT_DIR/android/app/build/outputs/apk/release/app-release.apk" \
    NVPN_RELEASE_JOIN_ANDROID_RECEIPT="$android_receipt" \
    NVPN_RELEASE_JOIN_ANDROID_FIPS_METADATA_RECEIPT="$android_fips_metadata" \
    NVPN_RELEASE_JOIN_IOS_DERIVED_DATA="$ios_derived_data" \
    NVPN_RELEASE_JOIN_IOS_APP_PATH="$ios_app" \
    NVPN_RELEASE_JOIN_IOS_XCTESTRUN="$ios_xctestrun" \
    NVPN_RELEASE_JOIN_IOS_RECEIPT="$ios_receipt" \
    NVPN_RELEASE_JOIN_IOS_PRODUCTION_RECEIPT="$ios_production_receipt" \
    NVPN_RELEASE_JOIN_IOS_FIPS_METADATA_RECEIPT="$ios_fips_metadata" \
    ./scripts/mobile-release-join-e2e.sh
  MOBILE_ANDROID_APP_READY=1
  MOBILE_IOS_APP_READY=1
}

run_windows_release_mobile_join_e2e_gate() {
  local mode="${NVPN_RELEASE_GATE_WINDOWS_MOBILE_JOIN_E2E:-${NVPN_RELEASE_GATE_MOBILE_JOIN_E2E:-required}}"
  local host="${NVPN_WINDOWS_SSH_HOST:-}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Windows/Pixel signed Release join e2e because NVPN_RELEASE_GATE_WINDOWS_MOBILE_JOIN_E2E=$mode"
      return
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|required)
      windows_vm_reachable "$host" \
        || { echo "Required Windows/Pixel join VM is unreachable." >&2; return 1; }
      ;;
    auto|AUTO|Auto|"")
      if ! windows_vm_reachable "$host"; then
        echo "Skipping Windows/Pixel signed Release join e2e because its VM is unreachable."
        return
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_WINDOWS_MOBILE_JOIN_E2E=$mode" >&2
      return 2
      ;;
  esac

  local result_dir android_apk android_install_receipt
  local android_result_dir android_receipt android_fips_metadata
  result_dir="${NVPN_RELEASE_JOIN_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-release-join}"
  android_result_dir="${NVPN_ANDROID_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-android}"
  android_receipt="${NVPN_MOBILE_ANDROID_RELEASE_RECEIPT:-$android_result_dir/mobile-android-release-artifact.json}"
  android_fips_metadata="${NVPN_ANDROID_FIPS_METADATA_RECEIPT:-$ROOT_DIR/artifacts/mobile-android/fips-linkage.json}"
  android_apk="$ROOT_DIR/android/app/build/outputs/apk/release/app-release.apk"
  android_install_receipt="$result_dir/android-release-install.json"
  [[ -f "$android_apk" && -f "$android_install_receipt" \
    && -f "$android_receipt" && -f "$android_fips_metadata" ]] || {
    echo "Windows/Pixel join requires the exact APK, artifact/FIPS receipts, and install receipt from the mobile join lane." >&2
    return 1
  }
  release_gate_run_with_timeout \
    "Windows/Pixel signed Release public-UI manual join e2e" \
    "$MOBILE_JOIN_E2E_TIMEOUT_SECS" \
    env \
      NVPN_RELEASE_JOIN_ANDROID_APK="$android_apk" \
      NVPN_RELEASE_JOIN_ANDROID_RECEIPT="$android_receipt" \
      NVPN_RELEASE_JOIN_ANDROID_FIPS_METADATA_RECEIPT="$android_fips_metadata" \
      NVPN_RELEASE_JOIN_ANDROID_INSTALL_RECEIPT="$android_install_receipt" \
      NVPN_RELEASE_JOIN_RESULT_DIR="$result_dir" \
      ./scripts/windows-vm-release-mobile-join-e2e.sh "$host"
}

run_linux_release_mobile_join_e2e_gate() {
  local mode="${NVPN_RELEASE_GATE_LINUX_MOBILE_JOIN_E2E:-${NVPN_RELEASE_GATE_MOBILE_JOIN_E2E:-required}}"
  local host="${NVPN_UBUNTU_SSH_HOST:-}"
  case "$mode" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Linux/Pixel signed Release join e2e because NVPN_RELEASE_GATE_LINUX_MOBILE_JOIN_E2E=$mode"
      return
      ;;
    1|true|TRUE|True|yes|YES|Yes|on|ON|On|required)
      ubuntu_vm_reachable \
        || { echo "Required Linux/Pixel join VM is unreachable." >&2; return 1; }
      ;;
    auto|AUTO|Auto|"")
      if ! ubuntu_vm_reachable; then
        echo "Skipping Linux/Pixel signed Release join e2e because its VM is unreachable."
        return
      fi
      ;;
    *)
      echo "Unsupported NVPN_RELEASE_GATE_LINUX_MOBILE_JOIN_E2E=$mode" >&2
      return 2
      ;;
  esac

  local result_dir android_result_dir android_receipt android_fips_metadata
  result_dir="${NVPN_RELEASE_JOIN_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-release-join}"
  android_result_dir="${NVPN_ANDROID_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-android}"
  android_receipt="${NVPN_MOBILE_ANDROID_RELEASE_RECEIPT:-$android_result_dir/mobile-android-release-artifact.json}"
  android_fips_metadata="${NVPN_ANDROID_FIPS_METADATA_RECEIPT:-$ROOT_DIR/artifacts/mobile-android/fips-linkage.json}"
  [[ -f "$android_receipt" && -f "$android_fips_metadata" ]] || {
    echo "Linux/Pixel join requires the exact Android artifact and FIPS receipts." >&2
    return 1
  }
  release_gate_run_with_timeout \
    "Linux/Pixel signed Release public-UI manual join e2e" \
    "$MOBILE_JOIN_E2E_TIMEOUT_SECS" \
    env \
      NVPN_RELEASE_JOIN_REUSE_ARTIFACTS=1 \
      NVPN_RELEASE_JOIN_ANDROID_APK="$ROOT_DIR/android/app/build/outputs/apk/release/app-release.apk" \
      NVPN_RELEASE_JOIN_ANDROID_RECEIPT="$android_receipt" \
      NVPN_RELEASE_JOIN_ANDROID_FIPS_METADATA_RECEIPT="$android_fips_metadata" \
      NVPN_RELEASE_JOIN_RESULT_DIR="$result_dir" \
      ./scripts/ubuntu-vm-release-mobile-join-e2e.sh "$host"
}

seal_frozen_ios_release_gate() {
  bool_is_true "${NVPN_RELEASE_IOS_FROZEN_ARCHIVE:-0}" || return 0
  local required_mode release_join_result_dir
  release_join_result_dir="${NVPN_RELEASE_JOIN_RESULT_DIR:-$ROOT_DIR/artifacts/mobile-release-join}"
  for required_mode in \
    NVPN_RELEASE_GATE_MOBILE_WG_EXIT_E2E \
    NVPN_RELEASE_GATE_MOBILE_UNDERLAY_E2E \
    NVPN_RELEASE_GATE_MOBILE_JOIN_E2E
  do
    bool_is_true "${!required_mode:-}" || {
      echo "Frozen iOS release requires $required_mode=1." >&2
      return 1
    }
  done
  python3 "$ROOT_DIR/scripts/ios_frozen_archive.py" seal-gate \
    --archive-receipt "$ROOT_DIR/dist/ios/frozen/archive-receipt.json" \
    --adhoc-receipt "$ROOT_DIR/dist/ios/frozen/release-testing-receipt.json" \
    --mobile-receipt "$NVPN_MOBILE_IOS_RELEASE_RECEIPT" \
    --mobile-join-ios-variant-receipt \
      "${NVPN_RELEASE_JOIN_IOS_VARIANT_RECEIPT:-$release_join_result_dir/ios-join-test-variant.json}" \
    --mobile-join-receipt "$release_join_result_dir/summary.json" \
    --mobile-wg-receipt "$RELEASE_GATE_PARALLEL_LOG_DIR/mobile-network/ios-wireguard-dns.json" \
    --mobile-underlay-receipt "$RELEASE_GATE_PARALLEL_LOG_DIR/mobile-network/ios-underlay-lifecycle.json" \
    --desktop-mobile-join-receipt "$release_join_result_dir/macos/summary.json" \
    --sealed-mobile-receipt "$ROOT_DIR/dist/ios/frozen/physical-mobile-receipt.json" \
    --output "$ROOT_DIR/dist/ios/frozen/physical-gate-seal.json" \
    --required-gate wireguard-exit-and-five-dns-policies \
    --required-gate background-foreground-and-rapid-start-stop \
    --required-gate wifi-radio-off-on-recovery \
    --required-gate bidirectional-mobile-qr-and-manual-join \
    --required-gate desktop-mobile-manual-join
  echo "Sealed the real-device gates to the frozen iOS archive."
}

docker_release_gates_enabled() {
  ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_DOCKER_E2E:-1}"
}

ensure_release_gate_docker_prerequisites() {
  local image
  local -a images=(
    rust:1.93-bookworm
    debian:bookworm-slim
    ubuntu:24.04
    "${NVPN_LINUX_ARM64_SMOKE_IMAGE:-ubuntu:24.04@sha256:19cad59657037cffa0ac9a48107019b768900ff1071140965827513ac866bd5e}"
    node:24-bookworm
    rust:1.94-bookworm
    docker/dockerfile:1.7
  )

  command -v docker >/dev/null 2>&1 || {
    echo "Docker is required by the release gate." >&2
    return 1
  }
  local docker_info_timeout="${NVPN_RELEASE_GATE_DOCKER_INFO_TIMEOUT_SECS:-15}"
  release_gate_run_with_timeout "Docker daemon readiness" "$docker_info_timeout" docker info >/dev/null || {
    echo "The Docker daemon is unavailable." >&2
    return 1
  }

  # Resolve registry-dependent inputs before any VM, device, or cold Rust
  # build. A warm release stays offline here; a cold release fails cheaply if
  # its registry is unavailable instead of wasting the completed test lanes.
  for image in "${images[@]}"; do
    if release_gate_run_with_timeout "Docker base image inspection" 15 \
      docker image inspect "$image" >/dev/null 2>&1; then
      printf 'Docker base image present: %s\n' "$image"
      continue
    fi
    printf 'Pulling missing release-gate base image: %s\n' "$image"
    release_gate_run_with_timeout "Docker base image download" 600 docker pull "$image"
  done
  release_gate_run_with_timeout "Docker vendored source context" 60 \
    python3 "$ROOT_DIR/scripts/check-docker-vendor-context.py" "$ROOT_DIR"
}

build_release_gate_docker_node_image() {
  docker compose \
    -p nostr-vpn-release-gate-image \
    -f "$ROOT_DIR/docker-compose.e2e.yml" \
    build node-a
}

build_release_gate_paid_exit_image() {
  local git_common_dir primary_checkout_parent image auto_image
  git_common_dir="$(git -C "$ROOT_DIR" rev-parse --path-format=absolute --git-common-dir)"
  primary_checkout_parent="$(dirname "$(dirname "$git_common_dir")")"
  image="${NVPN_RELEASE_GATE_PAID_EXIT_IMAGE:-nostr-vpn-release-gate-paid-exit-node}"
  auto_image="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_IMAGE:-$image}"

  env \
    COMPOSE_PROFILES=paid-exit \
    NVPN_EXIT_NODE_E2E_DOCKERFILE=Dockerfile.paid-exit-e2e \
    NVPN_EXIT_NODE_E2E_IMAGE="$image" \
    NVPN_CASHU_SERVICE_REPO_PATH="${NVPN_CASHU_SERVICE_REPO_PATH:-$primary_checkout_parent/cashu-service}" \
    NVPN_CASHU_SPILMAN_CHANNELS_REPO_PATH="${NVPN_CASHU_SPILMAN_CHANNELS_REPO_PATH:-$primary_checkout_parent/cashu_spilman_channels}" \
    docker compose \
      -p nostr-vpn-release-gate-paid-exit-image \
      -f "$ROOT_DIR/docker-compose.exit-node-e2e.yml" \
      build node-a
  if [[ "$auto_image" != "$image" ]]; then
    docker image tag "$image" "$auto_image"
  fi
}

build_release_gate_web_image() {
  local image startos_image umbrel_image build_ctx
  image="${NVPN_RELEASE_GATE_WEB_IMAGE:-nostr-vpn-release-gate-web}"
  startos_image="${NVPN_RELEASE_GATE_WEB_STARTOS_IMAGE:-$image}"
  umbrel_image="${NVPN_RELEASE_GATE_UMBREL_IMAGE:-$image}"

  if [[ -n "${release_cargo_lock_backup:-}" && -f "$release_cargo_lock_backup" ]]; then
    # umbrel/Dockerfile builds from crates.io without the temporary local-FIPS
    # path patch; stage the clean committed HEAD archive so Cargo.lock matches.
    build_ctx="$(mktemp -d "${TMPDIR:-/tmp}/nvpn-web-image-ctx.XXXXXX")"
    (
      trap 'rm -rf "$build_ctx"' EXIT
      git -C "$ROOT_DIR" archive HEAD | tar -xf - -C "$build_ctx"
      docker build -f "$build_ctx/umbrel/Dockerfile" -t "$image" "$build_ctx"
    )
  else
    docker build -f "$ROOT_DIR/umbrel/Dockerfile" -t "$image" "$ROOT_DIR"
  fi
  if [[ "$startos_image" != "$image" ]]; then
    docker image tag "$image" "$startos_image"
  fi
  if [[ "$umbrel_image" != "$image" && "$umbrel_image" != "$startos_image" ]]; then
    docker image tag "$image" "$umbrel_image"
  fi
}

build_release_gate_docker_images() {
  # These builds share BuildKit's Cargo registry cache. Keep them in one lane
  # so the wider release gate stays parallel without corrupting that cache.
  build_release_gate_docker_node_image
  if [[ "${1:-}" != --hosted ]]; then
    build_release_gate_paid_exit_image
  fi
  build_release_gate_web_image
}

run_docker_reusable_image_builds() {
  local mode="${1:-}"
  local node_image="${NVPN_E2E_NODE_IMAGE:-nostr-vpn-e2e-node}"
  local paid_image="${NVPN_RELEASE_GATE_PAID_EXIT_IMAGE:-nostr-vpn-release-gate-paid-exit-node}"
  local web_image="${NVPN_RELEASE_GATE_WEB_IMAGE:-nostr-vpn-release-gate-web}"
  local images_ready=1 img
  local -a required_images=("$node_image" "$web_image")
  [[ "$mode" == --hosted ]] || required_images+=("$paid_image")
  for img in "${required_images[@]}"; do
    if ! docker image inspect "$img" >/dev/null 2>&1; then
      images_ready=0
      break
    fi
  done
  if [[ -n "${RELEASE_GATE_STATE_DIR:-}" ]]; then
    local checkpoint_mode="" action
    ((images_ready == 1)) || checkpoint_mode="force"
    action="$(node "$RELEASE_GATE_STATE_TOOL" checkpoint "$RELEASE_GATE_STATE_DIR" "Docker reusable image builds" begin "$checkpoint_mode")"
    if [[ "$action" == reuse ]]; then
      printf 'Reusing validated Docker release-gate images for unchanged inputs.\n'
      return 0
    fi
    build_release_gate_docker_images "$mode"
    node "$RELEASE_GATE_STATE_TOOL" checkpoint "$RELEASE_GATE_STATE_DIR" "Docker reusable image builds" finish >/dev/null
  else
    build_release_gate_docker_images "$mode"
  fi
}

run_docker_signal_gates() {
  if ! docker_release_gates_enabled; then
    echo "Skipping Docker e2e because NVPN_RELEASE_GATE_DOCKER_E2E=${NVPN_RELEASE_GATE_DOCKER_E2E}"
    return
  fi

  # The standalone topology test keeps its longer soak default. The release
  # gate needs a short continuity assertion here because roaming, loaded
  # liveness, and idle CPU each get dedicated longer measurements below.
  NVPN_E2E_CONTINUITY_SECS="${NVPN_RELEASE_GATE_CONTINUITY_SECS:-15}" \
    NVPN_FIPS_NOSTR_DISCOVERY_POLICY="${NVPN_FIPS_ROUTED_UDP_DISCOVERY_POLICY:-open}" \
    ./scripts/e2e-fips-routed-udp-docker.sh
  NVPN_FIPS_NOSTR_DISCOVERY_POLICY="${NVPN_FIPS_NOSTR_DISCOVERY_POLICY:-configured_only}" \
    ./scripts/e2e-fips-roaming-docker.sh
}

run_mobile_qr_join_latency_gate() {
  if release_gate_mode_disabled "${NVPN_RELEASE_GATE_QR_JOIN_LATENCY:-1}"; then
    echo "Skipping mobile QR-join latency gate on this uncalibrated host."
    return 0
  fi
  # These real local-WebSocket tests use timing ceilings and intentionally
  # interrupt/restart a tunnel. Run them together in one Cargo invocation after
  # build contention has ended so their delivery and durable-retry measurements
  # remain useful without paying six separate Cargo startups.
  local -a join_tests=(
    websocket_seed_router_routes_new_recipient_without_preconverged_roster_peer
    two_websocket_seed_routers_route_new_recipient_without_preconverged_roster_peer
    websocket_seed_router_retries_durable_join_receipt_after_first_route_failure
    websocket_seed_router_delivers_durable_join_receipt_after_tunnel_restart
    desktop_mobile_manual_join_desktop_admin_via_websocket_seed
    desktop_mobile_manual_join_mobile_admin_via_websocket_seed
  )
  release_cargo_test_filter nostr-vpn-app-core "${join_tests[@]}"
}

run_local_fips_transit_gate() {
  release_cargo test "${release_cargo_lock_args[@]}" \
    -p nostr-vpn-core \
    --test fips_public_transit \
    local_two_seed_fips_tcp_transit_survives_client_churn \
    -- \
    --ignored \
    --test-threads=1
}

run_userspace_wireguard_exit_docker_gate() {
  # The kernel and userspace fixtures use the same Compose topology. Give the
  # userspace copy its own benchmark-network subnets so Docker can create both
  # projects concurrently without overlapping IPAM pools.
  env \
    NVPN_WG_EXIT_INTERNET_SUBNET="${NVPN_WG_EXIT_USERSPACE_INTERNET_SUBNET:-198.19.243.0/24}" \
    NVPN_WG_EXIT_PUBLIC_SUBNET="${NVPN_WG_EXIT_USERSPACE_PUBLIC_SUBNET:-198.19.244.0/24}" \
    NVPN_WG_EXIT_UPSTREAM_IP="${NVPN_WG_EXIT_USERSPACE_UPSTREAM_IP:-198.19.243.20}" \
    NVPN_WG_EXIT_UPSTREAM_PUBLIC_IP="${NVPN_WG_EXIT_USERSPACE_UPSTREAM_PUBLIC_IP:-198.19.244.20}" \
    NVPN_WG_EXIT_NODE_A_IP="${NVPN_WG_EXIT_USERSPACE_NODE_A_IP:-198.19.243.10}" \
    NVPN_WG_EXIT_NODE_B_IP="${NVPN_WG_EXIT_USERSPACE_NODE_B_IP:-198.19.243.11}" \
    NVPN_WG_EXIT_TARGET_IP="${NVPN_WG_EXIT_USERSPACE_TARGET_IP:-198.19.244.100}" \
    ./scripts/e2e-wireguard-exit-userspace-docker.sh
}

run_web_startos_manual_join_docker_gate() {
  env \
    NVPN_WEB_STARTOS_JOIN_IMAGE="${NVPN_RELEASE_GATE_WEB_STARTOS_IMAGE:-${NVPN_RELEASE_GATE_WEB_IMAGE:-nostr-vpn-release-gate-web}}" \
    ./scripts/e2e-web-startos-manual-join-docker.sh
}

run_umbrel_release_gate() {
  local image="${NVPN_RELEASE_GATE_UMBREL_IMAGE:-${NVPN_RELEASE_GATE_WEB_IMAGE:-nostr-vpn-release-gate-web}}"
  env \
    NOSTR_VPN_IMAGE="$image" \
    NVPN_UMBREL_WEB_E2E_SKIP_BUILD="${NVPN_UMBREL_WEB_E2E_SKIP_BUILD:-1}" \
    NVPN_UMBREL_WEB_E2E_PROJECT="${NVPN_RELEASE_GATE_UMBREL_WEB_PROJECT:-nostr-vpn-release-gate-umbrel-web}" \
    NVPN_UMBREL_WEB_PORT="${NVPN_RELEASE_GATE_UMBREL_WEB_PORT:-38180}" \
    ./scripts/e2e-umbrel-web-docker.sh
  env \
    NOSTR_VPN_IMAGE="$image" \
    NVPN_UMBREL_AUTH_JOIN_SKIP_BUILD=1 \
    NVPN_UMBREL_AUTH_JOIN_PROJECT="${NVPN_RELEASE_GATE_UMBREL_AUTH_PROJECT:-nostr-vpn-release-gate-umbrel-auth}" \
    NVPN_UMBREL_AUTH_JOIN_PROXY_PORT="${NVPN_RELEASE_GATE_UMBREL_PROXY_PORT:-38380}" \
    NVPN_UMBREL_AUTH_JOIN_AUTH_PORT="${NVPN_RELEASE_GATE_UMBREL_AUTH_PORT:-38300}" \
    NVPN_UMBREL_AUTH_JOIN_RPC_PORT="${NVPN_RELEASE_GATE_UMBREL_RPC_PORT:-38301}" \
    ./scripts/e2e-umbrel-auth-join-docker.sh
}

run_docker_isolated_functional_gates() {
  docker_release_gates_enabled || return 0

  # Both browser lanes share these dependencies. Complete installation before
  # starting either reader so a fresh runner cannot race the Umbrel setup.
  pnpm --dir "$ROOT_DIR/web/control-panel" install --frozen-lockfile
  pnpm --dir "$ROOT_DIR/web/control-panel" exec playwright install chromium

  # Pre-build the shared manual-join fixture once before launching parallel
  # browser lanes so they never contend on Cargo's target lock.
  if [[ -f "$ROOT_DIR/Cargo.toml" && -z "${NVPN_DESKTOP_MANUAL_JOIN_FIXTURE_BIN:-}" ]]; then
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}" \
      release_cargo build "${release_cargo_lock_args[@]}" --quiet \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p nostr-vpn-core --example desktop_manual_join_e2e_fixture
    local fixture_target_dir
    fixture_target_dir="$(
      CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}" \
        release_cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --no-deps --format-version 1 \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])'
    )"
    export NVPN_DESKTOP_MANUAL_JOIN_FIXTURE_BIN="$fixture_target_dir/debug/examples/desktop_manual_join_e2e_fixture"
  fi

  local lanes=()
  release_gate_parallel_start "Docker NAT-safe MTU" \
    env NVPN_E2E_CONTINUITY_SECS="${NVPN_RELEASE_GATE_CONTINUITY_SECS:-15}" \
    NVPN_FIPS_NOSTR_DISCOVERY_POLICY="${NVPN_FIPS_NOSTR_DISCOVERY_POLICY:-configured_only}" \
    ./scripts/e2e-fips-nat-safe-mtu-docker.sh
  lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  release_gate_parallel_start "Docker userspace WireGuard exit" \
    run_userspace_wireguard_exit_docker_gate
  lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  release_gate_parallel_start "Web/StartOS manual join" \
    run_web_startos_manual_join_docker_gate
  lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  release_gate_parallel_start "Umbrel authenticated requester join" \
    run_umbrel_release_gate
  lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  if [[ "${1:-}" == --hosted ]]; then
    # Paid-exit mint fixtures require the separate local release checkouts.
    release_gate_parallel_wait_group "${lanes[@]}"
    return
  fi

  release_gate_parallel_start "Docker automatic Spilman paid exit" \
    env \
    NVPN_EXIT_NODE_E2E_IMAGE="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_IMAGE:-${NVPN_RELEASE_GATE_PAID_EXIT_IMAGE:-nostr-vpn-release-gate-paid-exit-node}}" \
    NVPN_EXIT_NODE_E2E_PROJECT_NAME="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_PROJECT_NAME:-nostr-vpn-release-gate-paid-exit-auto}" \
    NVPN_E2E_INTERNET_SUBNET="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_PUBLIC_SUBNET:-198.19.246.0/24}" \
    NVPN_E2E_INTERNET_TARGET_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_TARGET_IP:-198.19.246.100}" \
    NVPN_EXIT_NODE_E2E_PUBLIC_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_PUBLIC_IP:-198.51.100.100}" \
    NVPN_E2E_CASHU_MINT_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_MINT_IP:-198.19.246.50}" \
    NVPN_E2E_WG_UPSTREAM_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_WG_UPSTREAM_IP:-198.19.246.20}" \
    NVPN_E2E_NODE_A_PUBLIC_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_NODE_A_IP:-198.19.246.10}" \
    NVPN_E2E_NAT_B_PUBLIC_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_NAT_B_IP:-198.19.246.11}" \
    NVPN_E2E_PRIVATE_B_SUBNET="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_PRIVATE_SUBNET:-172.31.246.0/24}" \
    NVPN_E2E_PRIVATE_B_GATEWAY_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_PRIVATE_GATEWAY_IP:-172.31.246.1}" \
    NVPN_E2E_NAT_B_PRIVATE_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_NAT_B_PRIVATE_IP:-172.31.246.2}" \
    NVPN_E2E_NODE_B_PRIVATE_IP="${NVPN_RELEASE_GATE_PAID_EXIT_AUTO_NODE_B_PRIVATE_IP:-172.31.246.3}" \
    ./scripts/e2e-paid-exit-automatic-docker.sh
  lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  release_gate_parallel_wait_group "${lanes[@]}"
}

run_docker_perf_gate() {
  docker_release_gates_enabled || return 0
  case "${NVPN_RELEASE_GATE_PERF_E2E:-1}" in
    0|false|FALSE|False|no|NO|No|off|OFF|Off)
      echo "Skipping Docker perf regression e2e because NVPN_RELEASE_GATE_PERF_E2E=${NVPN_RELEASE_GATE_PERF_E2E}"
      ;;
    *)
      local perf_output_dir
      perf_output_dir="$(release_gate_perf_output_dir)"
      echo "Writing Docker nvpn+FIPS perf artifacts to $perf_output_dir"
      NVPN_FIPS_NOSTR_DISCOVERY_POLICY="${NVPN_FIPS_NOSTR_DISCOVERY_POLICY:-configured_only}" \
        NVPN_PERF_OUTPUT_DIR="$perf_output_dir" \
        ./scripts/e2e-fips-perf-regression-docker.sh
      ;;
  esac
}

release_gate_cleanup_private_build_dirs() {
  local result_dir="${NVPN_RELEASE_JOIN_RESULT_DIR:-}"
  local path
  [[ -n "$result_dir" ]] || return 0
  [[ "$result_dir" == /* && "$result_dir" != "/" && ! -L "$result_dir" ]] || {
    echo "Refusing private build cleanup for unsafe release join directory." >&2
    return 1
  }
  [[ ! -e "$result_dir" || -d "$result_dir" ]] || {
    echo "Release join result path is not a directory." >&2
    return 1
  }
  [[ -d "$result_dir" ]] || return 0

  for path in "$result_dir"/.desktop-private-*; do
    [[ -e "$path" || -L "$path" ]] || continue
    [[ -d "$path" && ! -L "$path" ]] || {
      echo "Refusing unexpected private build path: $path" >&2
      return 1
    }
    rm -rf -- "$path"
  done
  for path in "$result_dir"/.desktop-private-*; do
    [[ ! -e "$path" && ! -L "$path" ]] || {
      echo "Private build path survived release-gate cleanup: $path" >&2
      return 1
    }
  done
}

release_gate_cleanup() {
  local status="$?" cleanup_failed=0
  trap - EXIT
  release_gate_timing_finish_active "$status" || cleanup_failed=1
  release_gate_parallel_cancel_all || cleanup_failed=1
  if [[ "${LINUX_PLATFORM_LANE_PRE_SYNCED:-0}" == "1" ]] \
    && ubuntu_vm_reachable
  then
    local ROOT="$ROOT_DIR"
    local SSH_HOST="${NVPN_UBUNTU_SSH_HOST:-}"
    local GUEST_SRC_ROOT="${NVPN_UBUNTU_GUEST_SRC_ROOT:-src}"
    local GUEST_REPO="$GUEST_SRC_ROOT/nostr-vpn-release-gate"
    ubuntu_vm_recover_stale_imported_release_bundle || cleanup_failed=1
  fi
  release_gate_cleanup_private_build_dirs || cleanup_failed=1
  restore_release_cargo_lock || cleanup_failed=1
  if [[ "$status" -eq 0 && "$cleanup_failed" -ne 0 ]]; then
    status=1
  fi
  if [[ -n "$RELEASE_GATE_STARTED_AT" ]] \
    && ! release_gate_timing_write_run_diagnostic \
      "$status" "$RELEASE_GATE_STARTED_AT" "$RELEASE_GATE_TARGET_SECS"
  then
    echo "Release gate could not write its diagnostic run summary." >&2
    status=1
  fi
  if [[ -n "$RELEASE_GATE_STATE_DIR" ]]; then
    node "$RELEASE_GATE_STATE_TOOL" finish "$RELEASE_GATE_STATE_DIR" "$status" || status=1
  fi
  exit "$status"
}

run_hosted_release_gate() {
  # The immutable bundle carries the mandatory native/fleet receipts. Hosted
  # runners independently check public source and self-contained Docker paths;
  # they cannot recreate devices, private VMs, or sibling mint repositories.
  release_gate_timing_run "Hosted static and Rust validation" run_host_validation_lane
  release_gate_timing_run "Local FIPS public transit" run_local_fips_transit_gate
  export NVPN_E2E_NODE_IMAGE="${NVPN_RELEASE_GATE_E2E_NODE_IMAGE:-nostr-vpn-e2e-node}"
  export NVPN_EXIT_NODE_E2E_IMAGE="$NVPN_E2E_NODE_IMAGE"
  release_gate_timing_run "Hosted Docker image builds" build_release_gate_docker_images --hosted
  export NVPN_E2E_SKIP_NODE_BUILD=1
  export NVPN_EXIT_NODE_E2E_SKIP_BUILD=1
  export NVPN_WEB_STARTOS_JOIN_IMAGE_READY=1
  export NVPN_UMBREL_WEB_E2E_SKIP_BUILD=1
  release_gate_timing_run "Docker routed continuity and roaming" run_docker_signal_gates
  release_gate_timing_run "Hosted Docker functional gates" run_docker_isolated_functional_gates --hosted
}

main() {
  local mode=full
  if (( $# > 0 )); then
    if [[ "$#" != 1 || "$1" != --hosted ]]; then
      echo "Usage: scripts/release-gate.sh [--hosted]" >&2
      return 2
    fi
    mode=hosted
    if ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_REQUIRE_COMPLETE:-0}"; then
      echo "Hosted verification cannot replace the complete physical/VM release gate." >&2
      return 2
    fi
  fi
  RELEASE_GATE_STARTED_AT="$(date +%s)"
  local log_dir="${NVPN_RELEASE_GATE_LOG_DIR:-$ROOT_DIR/artifacts/release-gate-logs/$(date -u +%Y%m%dT%H%M%SZ)}"
  release_gate_state_init "$ROOT_DIR"
  trap release_gate_cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  release_gate_parallel_init "$log_dir"
  release_gate_timing_init "$log_dir"
  HOST_LINUX_VM_BUNDLE_PATH_RECEIPT="$log_dir/host-linux-vm-bundle-path.txt"
  export HOST_LINUX_VM_BUNDLE_PATH_RECEIPT
  rm -f "$HOST_LINUX_VM_BUNDLE_PATH_RECEIPT"
  WINDOWS_PLATFORM_PREPARATION_RECEIPT="$log_dir/windows-platform-prepared.txt"
  WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT="$log_dir/windows-app-launch-prepared.txt"
  MACOS_PLATFORM_PREPARATION_RECEIPT="$log_dir/macos-platform-prepared.txt"
  LINUX_PLATFORM_PREPARATION_RECEIPT="$log_dir/linux-platform-prepared.txt"
  export WINDOWS_PLATFORM_PREPARATION_RECEIPT
  export WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT
  export MACOS_PLATFORM_PREPARATION_RECEIPT
  export LINUX_PLATFORM_PREPARATION_RECEIPT
  rm -f \
    "$WINDOWS_PLATFORM_PREPARATION_RECEIPT" \
    "$WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT" \
    "$MACOS_PLATFORM_PREPARATION_RECEIPT" \
    "$LINUX_PLATFORM_PREPARATION_RECEIPT"
  export WINDOWS_LANE_PRE_SYNCED=0
  export WINDOWS_APP_LAUNCH_PRE_VERIFIED=0
  export MACOS_PLATFORM_LANE_PRE_SYNCED=0
  export LINUX_PLATFORM_LANE_PRE_SYNCED=0
  export NVPN_MACOS_IMPORTED_RELEASE_ARTIFACT_READY=0
  local mobile_artifact_receipt_dir="$log_dir/mobile-release-artifacts"
  mkdir -p "$mobile_artifact_receipt_dir"
  export NVPN_MOBILE_ANDROID_RELEASE_RECEIPT="$mobile_artifact_receipt_dir/android.json"
  export NVPN_MOBILE_IOS_RELEASE_RECEIPT="$mobile_artifact_receipt_dir/ios.json"
  rm -f \
    "$NVPN_MOBILE_ANDROID_RELEASE_RECEIPT" \
    "$NVPN_MOBILE_IOS_RELEASE_RECEIPT"
  trap release_gate_cleanup EXIT

  release_gate_timing_run \
    "Complete release mode preflight" \
    release_gate_enforce_complete_real_network_modes
  release_gate_timing_run \
    "Complete fixture input preflight" \
    release_gate_require_complete_fixture_inputs
  if [[ "$mode" != hosted ]]; then
    release_gate_timing_run \
      "Host and VM environment preflight" \
      release_gate_preflight_host_and_vms
  fi
  release_gate_timing_run \
    "Seal exact release candidate" \
    seal_release_gate_app_candidate

  if docker_release_gates_enabled; then
    release_gate_timing_run \
      "Docker base image preflight" \
      ensure_release_gate_docker_prerequisites
  fi

  # Check Docker before spending time on source validation. Validate generated
  # metadata before any remote lane snapshots the unchanged candidate.
  release_gate_timing_run \
    "Dependency security preflight" \
    ./scripts/security-audit-rust.sh
  release_gate_timing_run \
    "Local candidate preflight" \
    run_release_gate_candidate_preflight

  if [[ "$mode" == hosted ]]; then
    run_hosted_release_gate
    echo "Hosted source and Docker verification passed; native release receipts remain required."
    return
  fi

  local windows_platform_requested_for_gate=0
  if windows_platform_lane_requested; then
    windows_platform_requested_for_gate=1
    # Seal crates.io/FIPS provenance while the exact candidate is still clean.
    # Later release preparation deliberately realizes a temporary Cargo graph.
    release_gate_timing_run \
      "Windows source provenance preflight" \
      prepare_windows_source_fips_receipt
  fi

  # These preparation lanes read or snapshot the tracked candidate. Join all
  # of them before any Cargo command: an ignored user Cargo patch config can
  # make even a nominally static check realize Cargo.lock. The already-synced
  # VM verification lanes start again below and overlap host validation.
  local platform_preparation_lanes=()
  if [[ "$windows_platform_requested_for_gate" == "1" ]]; then
    release_gate_parallel_start \
      "Windows platform preparation" \
      prepare_windows_platform_lane_sync
    platform_preparation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  fi

  local macos_platform_requested_for_gate=0
  if macos_platform_lane_requested; then
    macos_platform_requested_for_gate=1
    release_gate_parallel_start \
      "macOS platform preparation" \
      prepare_macos_platform_lane_sync
    platform_preparation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  fi

  local linux_platform_requested_for_gate=0
  if linux_platform_lane_requested; then
    linux_platform_requested_for_gate=1
    release_gate_parallel_start \
      "Linux platform preparation" \
      prepare_linux_platform_lane_sync
    platform_preparation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  elif linux_underlay_gate_reachable; then
    release_gate_parallel_start \
      "Linux host-built release bundle" \
      prepare_host_linux_vm_bundle_and_record
    platform_preparation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  fi

  # The completion step requires this exact archive and receipt. Build it
  # beside the remote preparation lanes so a missing ARM64 CLI can never turn
  # into a multi-hour end-of-gate surprise.
  release_gate_parallel_start \
    "Linux ARM64 CLI" \
    run_linux_arm64_cli_gate
  platform_preparation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  release_gate_parallel_wait_group "${platform_preparation_lanes[@]}"
  if [[ -e "$WINDOWS_PLATFORM_PREPARATION_RECEIPT" ]]; then
    platform_preparation_receipt_valid \
      "$WINDOWS_PLATFORM_PREPARATION_RECEIPT" windows || {
      echo "Windows platform preparation receipt is invalid." >&2
      return 1
    }
    export WINDOWS_LANE_PRE_SYNCED=1
  fi
  if [[ -e "$WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT" ]]; then
    platform_preparation_receipt_valid \
      "$WINDOWS_APP_LAUNCH_PREPARATION_RECEIPT" windows-app-launch || {
      echo "Windows app launch preparation receipt is invalid." >&2
      return 1
    }
    export WINDOWS_APP_LAUNCH_PRE_VERIFIED=1
  fi
  if [[ -e "$MACOS_PLATFORM_PREPARATION_RECEIPT" ]]; then
    platform_preparation_receipt_valid \
      "$MACOS_PLATFORM_PREPARATION_RECEIPT" macos || {
      echo "macOS platform preparation receipt is invalid." >&2
      return 1
    }
    export MACOS_PLATFORM_LANE_PRE_SYNCED=1
    export NVPN_MACOS_IMPORTED_RELEASE_ARTIFACT_READY=1
  fi
  if [[ -e "$LINUX_PLATFORM_PREPARATION_RECEIPT" ]]; then
    platform_preparation_receipt_valid \
      "$LINUX_PLATFORM_PREPARATION_RECEIPT" linux || {
      echo "Linux platform preparation receipt is invalid." >&2
      return 1
    }
    export LINUX_PLATFORM_LANE_PRE_SYNCED=1
  fi
  if [[ -e "$HOST_LINUX_VM_BUNDLE_PATH_RECEIPT" ]]; then
    load_host_linux_vm_bundle_path_receipt
  fi
  # The verified Linux bundle seeds the same immutable musl peer used by
  # desktop network tests. Reuse it after preparation rather than starting a
  # second cross-build, and finish before any network/idle measurement.
  release_gate_timing_run \
    "Desktop underlay peer preparation" \
    prepare_desktop_underlay_peer
  release_gate_timing_run \
    "Prepare exact local FIPS Cargo graph" \
    prepare_release_cargo_config

  local concurrent_validation_lanes=()
  if [[ "$windows_platform_requested_for_gate" == "1" ]]; then
    if [[ -f "$log_dir/windows-installer/installer-receipt.json" \
      && -f "$log_dir/desktop-dns-ui/windows/automatic.json" ]]
    then
      local current_win_cli_sha cached_win_ui_cli_sha
      current_win_cli_sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8-sig")).get("payloads",{}).get("cli",{}).get("sha256",""))' "$log_dir/windows-installer/installer-receipt.json" 2>/dev/null || true)"
      cached_win_ui_cli_sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8-sig")).get("cliExecutableSha256",""))' "$log_dir/desktop-dns-ui/windows/automatic.json" 2>/dev/null || true)"
      if [[ -z "$current_win_cli_sha" || "$current_win_cli_sha" != "$cached_win_ui_cli_sha" ]]; then
        rm -rf "$log_dir/desktop-dns-ui/windows"
      fi
    fi
    release_gate_parallel_start "Windows platform" \
      release_gate_checkpoint_run_with_receipts \
        "Windows platform UI" \
        "$log_dir/desktop-dns-ui/windows/automatic.json,$log_dir/desktop-dns-ui/windows/through-exit.json" \
        run_windows_platform_lane
    concurrent_validation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  fi

  if [[ "$linux_platform_requested_for_gate" == "1" ]]; then
    release_gate_parallel_start "Linux platform UI" \
      release_gate_checkpoint_run_with_receipts \
        "Linux platform UI" \
        "$log_dir/desktop-dns-ui/linux/automatic.json,$log_dir/desktop-dns-ui/linux/through-exit.json,$log_dir/paid-exit-seller-ui/linux/receipt.json" \
        run_linux_platform_lane
    concurrent_validation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  fi

  # Android static checks do not build Rust, and the Docker builder owns an
  # isolated context/cache. Start both immediately beside the remote platform
  # lanes; host Rust waits until synchronous static checks finish so Cargo
  # commands never race each other over the shared realized lock.
  release_gate_parallel_start \
    "Android compile, unit tests, and lint" \
    release_gate_checkpoint_run "Android static checks" run_android_static_validation_lane
  concurrent_validation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  local docker_build_requested=0
  if docker_release_gates_enabled; then
    export NVPN_E2E_NODE_IMAGE="${NVPN_RELEASE_GATE_E2E_NODE_IMAGE:-${NVPN_E2E_NODE_IMAGE:-nostr-vpn-e2e-node}}"
    export NVPN_EXIT_NODE_E2E_IMAGE="$NVPN_E2E_NODE_IMAGE"
    release_gate_parallel_start \
      "Docker reusable image builds" \
      run_docker_reusable_image_builds
    concurrent_validation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
    docker_build_requested=1
  fi

  release_gate_parallel_start "Host static and Rust validation" run_host_validation_lane
  concurrent_validation_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")

  local concurrent_validation_status=0
  release_gate_parallel_wait_group "${concurrent_validation_lanes[@]}" \
    || concurrent_validation_status=$?
  if ((concurrent_validation_status != 0)); then
    return "$concurrent_validation_status"
  fi

  if ((docker_build_requested)); then
    export NVPN_E2E_SKIP_NODE_BUILD=1
    export NVPN_PERF_SKIP_BUILD=1
    export NVPN_EXIT_NODE_E2E_SKIP_BUILD=1
    export NVPN_WEB_STARTOS_JOIN_IMAGE_READY=1
    export NVPN_UMBREL_WEB_E2E_SKIP_BUILD=1
  fi

  # The local FIPS websocket transit fixture and its deadline are product
  # evidence. Measure after build contention instead of relaxing the limit.
  release_gate_timing_run \
    "Local FIPS websocket transit timing regression" \
    release_gate_checkpoint_run \
      "Local FIPS websocket transit timing regression" \
      run_local_fips_websocket_timing_regression_gate

  # The real desktop proofs own their target VM and hypervisor topology. Join
  # every build lane before changing links, routes, driving macOS Accessibility,
  # or entering any latency/performance/device measurement.
  # Linux and Windows mutate VMs on the same hypervisor and remain serial.
  # The macOS VM is independent, so its UI/idle/network sequence can cover the
  # same wall-clock window without competing with the cold build lanes.
  local exclusive_desktop_lanes=()
  release_gate_parallel_start \
    "macOS post-build UI, idle CPU, and desktop network" \
    release_gate_checkpoint_run_with_receipts \
      "macOS post-build UI, idle CPU, and desktop network" \
      "$log_dir/desktop-network/macos.json,$log_dir/desktop-dns-ui/macos/app-artifact.json,$log_dir/desktop-dns-ui/macos/cases/paid-exit-seller.json" \
      run_macos_post_build_lane
  exclusive_desktop_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  release_gate_parallel_start \
    "Linux exclusive desktop network" \
    release_gate_checkpoint_run_with_receipts \
      "Linux exclusive desktop network" \
      "$log_dir/desktop-network/linux.json" \
      run_linux_exclusive_desktop_gates
  exclusive_desktop_lanes+=("$RELEASE_GATE_PARALLEL_LAST_INDEX")
  release_gate_parallel_wait_group "${exclusive_desktop_lanes[@]}"
  release_gate_timing_run \
    "Windows exclusive desktop network" \
    release_gate_checkpoint_run_with_receipts \
      "Windows exclusive desktop network" \
      "$log_dir/desktop-network/windows.json" \
      run_windows_exclusive_desktop_gates
  release_gate_timing_run \
    "Paid-exit seller UI receipt validation" \
    verify_paid_exit_seller_ui_gates

  # Keep physical phone work in one window after desktop/build contention.
  # Avoid a long Docker/perf idle gap before iPhone automation is needed again.
  # Retain the existing artifact order and serialize every lane that shares a
  # phone or mutates its radio.
  release_gate_timing_run \
    "Physical mobile idle CPU" \
    run_mobile_idle_cpu_gates
  release_gate_timing_run \
    "Physical mobile WireGuard exit and DNS" \
    run_mobile_wireguard_exit_gates
  release_gate_timing_run \
    "Android legacy package replacement" \
    run_android_legacy_replacement_gate
  release_gate_timing_run \
    "Physical mobile underlay recovery" \
    run_mobile_underlay_change_gates

  # One physical Pixel cannot safely serve multiple admin/joiner drivers at
  # once. Keep these exact-artifact public-UI lanes serial, while reusing the
  # already installed signed APK and host-built desktop artifacts.
  release_gate_timing_run \
    "iOS and Android bidirectional release join" \
    run_mobile_join_e2e_gate
  # All iOS inputs now exist, including the macOS/iPhone join. Seal them before
  # unrelated checks can fail; recovery can validate this artifact-bound proof
  # without starting another iPhone UI session. The full gate still must pass.
  release_gate_timing_run \
    "Seal frozen iOS physical gate" \
    seal_frozen_ios_release_gate
  release_gate_timing_run \
    "Windows and Android release join" \
    run_windows_release_mobile_join_e2e_gate
  release_gate_timing_run \
    "Linux and Android release join" \
    run_linux_release_mobile_join_e2e_gate

  release_gate_timing_run \
    "Local mobile QR join latency" \
    release_gate_checkpoint_run \
      "Local mobile QR join latency" \
      run_mobile_qr_join_latency_gate
  release_gate_timing_run \
    "Local FIPS public transit" \
    release_gate_checkpoint_run \
      "Local FIPS public transit" \
      run_local_fips_transit_gate

  # Routed idle CPU and roaming remain serial. The remaining functional Docker
  # projects have isolated names/subnets and no timing assertions, so overlap
  # them and join before throughput measurements begin.
  release_gate_timing_run \
    "Docker routed continuity and roaming" \
    release_gate_checkpoint_run \
      "Docker routed continuity and roaming" \
      run_docker_signal_gates
  release_gate_timing_run \
    "Docker isolated functional gates" \
    release_gate_checkpoint_run \
      "Docker isolated functional gates" \
      run_docker_isolated_functional_gates
  release_gate_timing_run \
    "Docker performance regression" \
    release_gate_checkpoint_run \
      "Docker performance regression" \
      run_docker_perf_gate

  local elapsed target_status
  elapsed="$(( $(date +%s) - RELEASE_GATE_STARTED_AT ))"
  if (( elapsed <= RELEASE_GATE_TARGET_SECS )); then
    target_status="met"
  else
    target_status="missed"
  fi
  printf '{\n  "elapsedSeconds": %d,\n  "targetSeconds": %d,\n  "targetStatus": "%s"\n}\n' \
    "$elapsed" "$RELEASE_GATE_TARGET_SECS" "$target_status" \
    >"$log_dir/release-gate-summary.json"
  printf 'Release gate passed in %ss; %ss target %s. Lane logs and summary: %s\n' \
    "$elapsed" "$RELEASE_GATE_TARGET_SECS" "$target_status" "$log_dir"
}

main "$@"
