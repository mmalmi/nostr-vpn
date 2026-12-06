#!/usr/bin/env bash

# Fast upfront checks (<3s total) for host disk space and target VM readiness so
# misconfigured VM state fails immediately instead of 15-30 minutes into a gate.
release_gate_preflight_host_and_vms() {
  local min_gib="${NVPN_RELEASE_GATE_MIN_FREE_GIB:-10}"
  if [[ "$min_gib" =~ ^[0-9]+$ ]] && ((min_gib > 0)); then
    local avail_kib avail_gib
    avail_kib="$(df -Pk "$ROOT_DIR" 2>/dev/null | awk 'NR==2 {print $4}')"
    if [[ "$avail_kib" =~ ^[0-9]+$ ]]; then
      avail_gib=$((avail_kib / 1024 / 1024))
      if ((avail_gib < min_gib)); then
        printf 'Release gate host preflight failed: only %s GiB free at %s (need >= %s GiB).\n' \
          "$avail_gib" "$ROOT_DIR" "$min_gib" >&2
        return 1
      fi
    fi
  fi

  local tmp_dir pids=() labels=() status=0 i
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/nvpn-vm-preflight.XXXXXX")"

  if ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_WINDOWS_SERVICE_TOGGLE_E2E:-required}" \
    && [[ -n "${NVPN_WINDOWS_SSH_HOST:-}" ]]
  then
    (
      if windows_vm_reachable "$NVPN_WINDOWS_SSH_HOST"; then
        local ps_script ps_encoded out
        ps_script='if (Get-Service NvpnService -ErrorAction SilentlyContinue) { Write-Output "PRESENT" } else { Write-Output "ABSENT" }'
        ps_encoded="$(printf '%s' "$ps_script" | iconv -t UTF-16LE | base64 | tr -d '\n')"
        windows_ssh_command "$NVPN_WINDOWS_SSH_HOST"
        out="$("${WINDOWS_SSH_CMD[@]}" powershell.exe -NoProfile -NonInteractive -EncodedCommand "$ps_encoded" 2>/dev/null | tr -d '\r\n')"
        if [[ "$out" == "PRESENT" ]]; then
          printf 'Windows VM preflight failed: NvpnService is installed on %s. Back up and remove NvpnService before starting release-gate (service-toggle and isolated manual-join UI gates require NvpnService to be absent).\n' \
            "$NVPN_WINDOWS_SSH_HOST" >"$tmp_dir/win.err"
          exit 1
        fi
      fi
    ) &
    pids+=("$!")
    labels+=("win")
  fi

  if ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_MACOS_WG_EXIT_E2E:-auto}" \
    && [[ -n "${NVPN_MACOS_SSH_HOST:-}" && -n "${NVPN_MACOS_WG_FIXTURE_HOST_IP:-}" ]]
  then
    (
      if macos_vm_reachable; then
        local primary_iface="${NVPN_MACOS_PRIMARY_INTERFACE:-en0}"
        local route_iface
        route_iface="$(ssh -o BatchMode=yes -o ConnectTimeout=5 "$NVPN_MACOS_SSH_HOST" \
          "route -n get '$NVPN_MACOS_WG_FIXTURE_HOST_IP' 2>/dev/null | awk '/interface:/ {print \$2; exit}'" \
          2>/dev/null | tr -d '\r\n')"
        if [[ -n "$route_iface" && "$route_iface" != "$primary_iface" ]]; then
          printf 'macOS VM preflight failed: route to fixture host %s on %s uses %s instead of primary underlay %s. Disable conflicting LAN interfaces (e.g. Ethernet 2) before starting release-gate.\n' \
            "$NVPN_MACOS_WG_FIXTURE_HOST_IP" "$NVPN_MACOS_SSH_HOST" "$route_iface" "$primary_iface" >"$tmp_dir/macos.err"
          exit 1
        fi
      fi
    ) &
    pids+=("$!")
    labels+=("macos")
  fi

  if ! release_gate_mode_disabled "${NVPN_RELEASE_GATE_LINUX_MOBILE_JOIN_E2E:-auto}" \
    && [[ -n "${NVPN_UBUNTU_SSH_HOST:-}" ]]
  then
    (
      if ubuntu_vm_reachable; then
        local blockers
        ubuntu_ssh_command "$NVPN_UBUNTU_SSH_HOST"
        blockers="$("${UBUNTU_SSH_CMD[@]}" bash -lc '
          issues=()
          systemctl is-active --quiet nvpn.service 2>/dev/null && issues+=("nvpn.service active")
          [[ -e /etc/systemd/system/nvpn.service || -L /etc/systemd/system/nvpn.service ]] && issues+=("/etc/systemd/system/nvpn.service present")
          [[ -e /usr/local/bin/nvpn || -L /usr/local/bin/nvpn ]] && issues+=("/usr/local/bin/nvpn present")
          [[ -e "$HOME/.config/nvpn" || -L "$HOME/.config/nvpn" ]] && issues+=("$HOME/.config/nvpn present")
          if ((${#issues[@]})); then
            IFS="; "; printf "%s\n" "${issues[*]}"
          fi
        ' 2>/dev/null | tr -d '\r')"
        if [[ -n "$blockers" ]]; then
          printf 'Ubuntu VM preflight failed on %s: %s. Back up and clear the service/profile slot before starting release-gate (Linux/Android join requires an empty service and CLI profile slot).\n' \
            "$NVPN_UBUNTU_SSH_HOST" "$blockers" >"$tmp_dir/ubuntu.err"
          exit 1
        fi
      fi
    ) &
    pids+=("$!")
    labels+=("ubuntu")
  fi

  for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
      status=1
      if [[ -s "$tmp_dir/${labels[$i]}.err" ]]; then
        cat "$tmp_dir/${labels[$i]}.err" >&2
      fi
    fi
  done
  rm -rf "$tmp_dir"
  return "$status"
}
