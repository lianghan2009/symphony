#!/usr/bin/env bash
set -euo pipefail

workspace="${1:?workspace is required}"
allowed_keys="${2:-}"
hook_command="${3:?hook command is required}"

case "$workspace" in
  /mnt/[a-zA-Z]/*) ;;
  *)
    printf 'restricted hook workspace must be a WSL-mounted Windows path: %s\n' "$workspace" >&2
    exit 70
    ;;
esac

if [[ "$workspace" =~ [[:space:]] ]]; then
  printf 'restricted hook workspace must not contain whitespace: %s\n' "$workspace" >&2
  exit 71
fi

if [[ ! -d "$workspace" || -L "$workspace" ]]; then
  printf 'restricted hook workspace must be an existing non-symlink directory: %s\n' "$workspace" >&2
  exit 71
fi

tmp="$workspace/.tmp"
home="$tmp/home"
gh_config_dir="$tmp/gh"
git_config_global="$tmp/gitconfig"

for required_path in "$tmp" "$home" "$gh_config_dir"; do
  if [[ ! -d "$required_path" || -L "$required_path" ]]; then
    printf 'restricted hook path must be an existing non-symlink directory: %s\n' "$required_path" >&2
    exit 72
  fi
done

if [[ ! -f "$git_config_global" || -L "$git_config_global" || -s "$git_config_global" ]]; then
  printf 'restricted hook git config must be an empty regular file: %s\n' "$git_config_global" >&2
  exit 73
fi

mapfile -t preexisting_mount_targets < <(
  /usr/bin/findmnt --raw --noheadings --output TARGET | /usr/bin/sort --unique
)
for target in "${preexisting_mount_targets[@]}"; do
  case "$target" in
    "$workspace"|"$workspace"/*)
      printf 'restricted hook workspace contains a pre-existing mount: %s\n' "$target" >&2
      exit 82
      ;;
  esac
done

/usr/bin/mount --make-rprivate /

mapfile -t mount_targets < <(
  /usr/bin/findmnt --raw --noheadings --output TARGET |
    /usr/bin/awk '{ print length($0) "\t" $0 }' |
    /usr/bin/sort --numeric-sort --reverse |
    /usr/bin/cut --fields=2-
)

for target in "${mount_targets[@]}"; do
  case "$target" in
    "$workspace"|"$workspace"/*) continue ;;
  esac

  if ! /usr/bin/mount --bind "$target" "$target" 2>/dev/null; then
    if ! /usr/bin/findmnt --noheadings --output OPTIONS --target "$target" | /usr/bin/head -n 1 | /bin/grep -Eq '(^|,)ro(,|$)'; then
      printf 'failed to isolate writable mount: %s\n' "$target" >&2
      exit 74
    fi
  fi

  remount_options="remount,bind,ro"
  case "$target" in
    /) remount_options="remount,ro" ;;
    /mnt/[a-zA-Z]) remount_options="$remount_options,noexec,nosuid,nodev" ;;
  esac

  if ! /usr/bin/mount -o "$remount_options" "$target" "$target" 2>/dev/null; then
    if ! /usr/bin/findmnt --noheadings --output OPTIONS --target "$target" | /usr/bin/head -n 1 | /bin/grep -Eq '(^|,)ro(,|$)'; then
      printf 'failed to remount target read-only: %s\n' "$target" >&2
      exit 75
    fi
  fi
done

/usr/bin/mount --bind "$workspace" "$workspace"
/usr/bin/mount -o remount,bind,rw,noexec,nosuid,nodev "$workspace" "$workspace"

root_options="$(/usr/bin/findmnt --noheadings --output OPTIONS --target / | /usr/bin/tail -n 1)"
issue_options="$(/usr/bin/findmnt --noheadings --output OPTIONS --target "$workspace" | /usr/bin/tail -n 1)"

if ! /bin/grep -Eq '(^|,)ro(,|$)' <<< "$root_options"; then
  printf 'root filesystem remained writable after isolation\n' >&2
  exit 76
fi

for required_option in rw noexec nosuid nodev; do
  if ! /bin/grep -Eq "(^|,)${required_option}(,|$)" <<< "$issue_options"; then
    printf 'issue mount is missing required option %s: %s\n' "$required_option" "$issue_options" >&2
    exit 79
  fi
done

if ! non_issue_writable_mounts="$(
  while IFS= read -r target; do
    options="$(/usr/bin/findmnt --noheadings --output OPTIONS --target "$target" | /usr/bin/tail -n 1)"
    if /bin/grep -Eq '(^|,)rw(,|$)' <<< "$options" &&
       [[ "$target" != "$workspace" && "$target" != "$workspace"/* ]]; then
      printf '%s\n' "$target"
    fi
  done < <(/usr/bin/findmnt --raw --noheadings --output TARGET | /usr/bin/sort --unique)
)"; then
  printf 'failed to enumerate writable mounts\n' >&2
  exit 81
fi

if [[ -n "$non_issue_writable_mounts" ]]; then
  printf 'non-issue writable mounts remained after isolation:\n%s\n' "$non_issue_writable_mounts" >&2
  exit 80
fi

env_args=(
  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  "HOME=$home"
  "XDG_CONFIG_HOME=$tmp/xdg"
  "TMP=$tmp"
  "TEMP=$tmp"
  "TMPDIR=$tmp"
  "GH_CONFIG_DIR=$gh_config_dir"
  "GH_PROMPT_DISABLED=1"
  "GIT_CONFIG_GLOBAL=$git_config_global"
  "GIT_CONFIG_NOSYSTEM=1"
  "GIT_TERMINAL_PROMPT=0"
  "GCM_INTERACTIVE=Never"
  "GIT_CONFIG_COUNT=2"
  "GIT_CONFIG_KEY_0=credential.helper"
  "GIT_CONFIG_VALUE_0="
  "GIT_CONFIG_KEY_1=safe.directory"
  "GIT_CONFIG_VALUE_1=$workspace"
  "SYMPHONY_HOOK_RESTRICTED=1"
)

requested_keys=()
if [[ "$allowed_keys" != "-" ]]; then
  IFS=',' read -r -a requested_keys <<< "$allowed_keys"
fi
for key in "${requested_keys[@]}"; do
  [[ -z "$key" ]] && continue

  if [[ ! "$key" =~ ^[A-Z_][A-Z0-9_]*$ ]]; then
    printf 'invalid restricted hook environment key: %s\n' "$key" >&2
    exit 77
  fi

  case "$key" in
    LINEAR_API_KEY|LINEAR_ASSIGNEE|SYMPHONY_FASTPATH_GITHUB_TOKEN|WSLENV)
      printf 'forbidden restricted hook environment key: %s\n' "$key" >&2
      exit 78
      ;;
  esac

  if [[ -v "$key" ]]; then
    env_args+=("$key=${!key}")
  fi
done

cd "$workspace"

exec /usr/bin/env -i "${env_args[@]}" \
  /usr/bin/setpriv --no-new-privs \
  /usr/sbin/capsh --drop=all --groups= --gid=65534 --uid=65534 -- \
  -c "$hook_command"
