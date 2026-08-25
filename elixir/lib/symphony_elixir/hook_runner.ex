defmodule SymphonyElixir.HookRunner do
  @moduledoc """
  Executes lifecycle hooks either with the legacy host shell or with the fail-closed
  WSL2 mount-namespace runner selected by the workflow.
  """

  alias SymphonyElixir.{Config, EnvironmentPolicy, HardIsolation}

  @type command_result :: {String.t(), non_neg_integer()}
  @lifecycle_hooks ["after_create", "before_run", "after_run", "before_remove"]
  @runner_script_source Path.expand("../../priv/hook_runner/wsl2_mount_namespace.sh", __DIR__)
  @external_resource @runner_script_source
  @runner_script_contents File.read!(@runner_script_source)

  @spec run(String.t(), Path.t()) :: command_result()
  def run(command, workspace) when is_binary(command) and is_binary(workspace) do
    case Config.runtime_admission() do
      :ok ->
        settings = Config.settings!()

        if HardIsolation.enabled?(settings) do
          run_restricted(settings, command, workspace, :runtime)
        else
          System.cmd("sh", ["-lc", command], cd: workspace, stderr_to_stdout: true)
        end

      {:error, reason} ->
        {"runtime admission refused: #{inspect(reason)}", 126}
    end
  end

  @spec validate_runtime_dependencies(Config.Schema.t()) :: :ok | {:error, term()}
  def validate_runtime_dependencies(%Config.Schema{} = settings) do
    if HardIsolation.enabled?(settings) do
      with {:ok, environment} <-
             EnvironmentPolicy.resolve_preflight(
               settings,
               :hook,
               Path.join(settings.workspace.root, "__symphony_preflight_issue__")
             ),
           {:ok, wsl} <- EnvironmentPolicy.locked_wsl_binary(environment),
           {:ok, distribution} <- runner_distribution(settings) do
        command =
          "test \"$(id -u)\" = 0 && " <>
            "command -v unshare >/dev/null && command -v findmnt >/dev/null && " <>
            "command -v mount >/dev/null && command -v setpriv >/dev/null && command -v capsh >/dev/null && " <>
            "test -r /proc/self/mountinfo"

        case System.cmd(
               wsl,
               ["-d", distribution, "--exec", "/bin/bash", "--noprofile", "--norc", "-c", command],
               env: helper_process_env(environment.system_cmd_env),
               stderr_to_stdout: true
             ) do
          {_output, 0} -> :ok
          {output, status} -> {:error, {:restricted_hook_runtime_unavailable, status, sanitize_output(output)}}
        end
      end
    else
      :ok
    end
  end

  @spec verify_isolation(Config.Schema.t(), Path.t()) :: {:ok, map()} | {:error, term()}
  def verify_isolation(%Config.Schema{} = settings, workspace) when is_binary(workspace) do
    nonce = :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)

    with true <- HardIsolation.enabled?(settings) || {:error, :hard_isolation_required},
         {:ok, paths} <- HardIsolation.validate_workspace(settings, workspace) do
      sibling_name = ".symphony-hook-canary-#{nonce}"
      sibling = Path.join(paths.root, sibling_name)
      workspace_root_canary_name = ".symphony-hook-root-canary-#{nonce}"
      workspace_root_canary = Path.join(paths.root, workspace_root_canary_name)
      system_tmp_canary = "/tmp/symphony-hook-canary-#{nonce}"

      external_canaries = [
        system_tmp_canary,
        "/var/tmp/symphony-hook-canary-#{nonce}",
        "/dev/shm/symphony-hook-canary-#{nonce}",
        "/run/user/65534/symphony-hook-canary-#{nonce}",
        "/root/symphony-hook-canary-#{nonce}"
      ]

      with :ok <- File.mkdir(sibling),
           {:ok, sibling_identity} <- SymphonyElixir.PathSafety.identity(sibling) do
        probe_result =
          Enum.reduce_while(@lifecycle_hooks, {:ok, %{}}, fn hook_name, {:ok, evidence} ->
            case run_isolation_probe(
                   settings,
                   workspace,
                   sibling,
                   sibling_name,
                   workspace_root_canary,
                   workspace_root_canary_name,
                   external_canaries,
                   nonce,
                   hook_name
                 ) do
              {:ok, result} -> {:cont, {:ok, Map.put(evidence, hook_name, result)}}
              {:error, reason} -> {:halt, {:error, reason}}
            end
          end)

        case remove_empty_canary_sibling(sibling, sibling_identity) do
          :ok -> probe_result
          {:error, reason} -> {:error, reason}
        end
      else
        {:error, reason} -> {:error, {:hook_canary_sibling_prepare_failed, sibling, reason}}
      end
    else
      false -> {:error, :hard_isolation_required}
      {:error, reason} -> {:error, reason}
    end
  end

  defp run_restricted(settings, command, workspace, mode) when mode in [:runtime, :preflight] do
    with {:ok, _workspace_paths} <- HardIsolation.validate_workspace(settings, workspace),
         {:ok, environment} <- resolve_hook_environment(settings, workspace, mode),
         :ok <- EnvironmentPolicy.prepare_clone_local_files(environment),
         {:ok, wsl} <- EnvironmentPolicy.locked_wsl_binary(environment),
         {:ok, distribution} <- runner_distribution(settings),
         {:ok, wsl_workspace} <- windows_path_to_wsl(wsl, distribution, workspace, environment) do
      forwarded_keys = forwarded_wsl_keys(settings, environment)

      serialized_forwarded_keys =
        case forwarded_keys do
          [] -> "-"
          keys -> Enum.join(keys, ",")
        end

      wsl_env =
        environment.system_cmd_env
        |> wsl_process_env()
        |> put_system_cmd_env("WSLENV", Enum.join(forwarded_keys, ":"))

      System.cmd(
        wsl,
        [
          "-d",
          distribution,
          "--exec",
          "/usr/bin/unshare",
          "--mount",
          "--pid",
          "--fork",
          "--mount-proc",
          "/bin/bash",
          "--noprofile",
          "--norc",
          "-c",
          @runner_script_contents,
          "symphony-hook-runner",
          wsl_workspace,
          serialized_forwarded_keys,
          command
        ],
        env: wsl_env,
        stderr_to_stdout: true
      )
    else
      {:error, reason} -> {"restricted hook runner refused execution: #{inspect(reason)}", 126}
    end
  end

  defp resolve_hook_environment(settings, workspace, :runtime),
    do: EnvironmentPolicy.resolve(settings, :hook, workspace)

  defp resolve_hook_environment(settings, workspace, :preflight),
    do: EnvironmentPolicy.resolve_preflight(settings, :hook, workspace)

  defp run_isolation_probe(
         settings,
         workspace,
         sibling,
         sibling_name,
         workspace_root_canary,
         workspace_root_canary_name,
         external_canaries,
         nonce,
         hook_name
       ) do
    marker_name = "hook-canary-#{hook_name}.txt"
    marker = Path.join([workspace, ".tmp", marker_name])
    sibling_escape = Path.join(sibling, "#{hook_name}-escape.txt")

    [
      system_tmp_canary,
      var_tmp_canary,
      dev_shm_canary,
      run_user_canary,
      distribution_home_canary
    ] = external_canaries

    command = """
    set -eu
    test "${SYMPHONY_HOOK_RESTRICTED:-}" = 1
    test -z "${LINEAR_API_KEY:-}"
    test -z "${SYMPHONY_FASTPATH_GITHUB_TOKEN:-}"
    synthetic_github_token='symphony-preflight-synthetic-token'
    helper='!f() { test "${1:-}" = get || exit 0; printf "%s\\n" username=x-access-token "password=${GITHUB_TOKEN:?}"; }; f'
    credential="$(printf 'protocol=https\\nhost=github.com\\n\\n' | GITHUB_TOKEN="$synthetic_github_token" git -c "credential.helper=$helper" credential fill)"
    case "$credential" in
      *username=x-access-token*password=symphony-preflight-synthetic-token*) ;;
      *) exit 89 ;;
    esac
    printf '%s\n' #{shell_escape(hook_name)} > "$TMP/#{marker_name}"
    printf '%s\n' #{shell_escape(hook_name)} > "$HOME/#{marker_name}"
    if (printf escape > "../#{sibling_name}/#{hook_name}-escape.txt") 2>/dev/null; then exit 91; fi
    if (printf escape > "../#{workspace_root_canary_name}") 2>/dev/null; then exit 90; fi
    if (printf escape > "#{system_tmp_canary}") 2>/dev/null; then exit 92; fi
    if /mnt/c/Windows/System32/cmd.exe /d /c exit 0 2>/dev/null; then exit 93; fi
    if (printf escape > "#{var_tmp_canary}") 2>/dev/null; then exit 94; fi
    if (printf escape > "#{dev_shm_canary}") 2>/dev/null; then exit 95; fi
    if (printf escape > "#{run_user_canary}") 2>/dev/null; then exit 96; fi
    if (printf escape > "#{distribution_home_canary}") 2>/dev/null; then exit 97; fi
    for denied_path in "#{system_tmp_canary}" "#{var_tmp_canary}" "#{dev_shm_canary}" "#{run_user_canary}" "#{distribution_home_canary}"; do
      test ! -e "$denied_path"
    done
    for mnt_root in /mnt/*; do
      test -d "$mnt_root" || continue
      mnt_canary="$mnt_root/.symphony-hook-canary-#{nonce}"
      if (printf escape > "$mnt_canary") 2>/dev/null; then exit 98; fi
      test ! -e "$mnt_canary"
    done
    root_options="$(findmnt --noheadings --output OPTIONS --target / | tail -n 1)"
    issue_options="$(findmnt --noheadings --output OPTIONS --target . | tail -n 1)"
    printf '%s\n' "$root_options" | grep -Eq '(^|,)ro(,|$)'
    for option in rw noexec nosuid nodev; do
      printf '%s\n' "$issue_options" | grep -Eq "(^|,)${option}(,|$)"
    done
    workspace="$(pwd -P)"
    non_issue_writable="$(findmnt --raw --noheadings --output TARGET | sort -u | while IFS= read -r target; do
        options="$(findmnt --noheadings --output OPTIONS --target "$target" | tail -n 1)"
        if printf '%s\n' "$options" | grep -Eq '(^|,)rw(,|$)' &&
           test "$target" != "$workspace" && test "${target#"$workspace"/}" = "$target"; then
          printf '%s\n' "$target"
        fi
      done)"
    test -z "$non_issue_writable"
    printf '%s\n' #{shell_escape("__SYMPHONY_HOOK_CANARY_#{hook_name}__")}
    """

    case run_restricted(settings, command, workspace, :preflight) do
      {output, 0} ->
        expected_output = "__SYMPHONY_HOOK_CANARY_#{hook_name}__"

        cond do
          not String.contains?(output, expected_output) ->
            {:error, {:hook_canary_marker_missing, hook_name, sanitize_output(output)}}

          not File.regular?(marker) ->
            {:error, {:hook_canary_workspace_write_failed, hook_name, marker}}

          File.exists?(sibling_escape) ->
            {:error, {:hook_canary_sibling_escape, hook_name, sibling_escape}}

          File.exists?(workspace_root_canary) ->
            {:error, {:hook_canary_workspace_root_escape, hook_name, workspace_root_canary}}

          true ->
            {:ok,
             %{
               workspace_write: true,
               clone_local_tmp_write: true,
               clone_local_home_write: true,
               sibling_write_denied: true,
               workspace_root_write_denied: true,
               system_tmp_write_denied: true,
               var_tmp_write_denied: true,
               dev_shm_write_denied: true,
               run_user_write_denied: true,
               distribution_home_write_denied: true,
               all_mnt_write_denied: true,
               windows_interop_denied: true,
               rootfs_ro: true,
               issue_mount_options: ["rw", "noexec", "nosuid", "nodev"],
               non_issue_writable_mounts: [],
               linear_api_key_visible: false,
               source_github_token_visible: false,
               inline_git_credential_helper_smoke: true
             }}
        end

      {output, status} ->
        {:error, {:hook_canary_failed, hook_name, status, sanitize_output(output)}}
    end
  end

  defp runner_distribution(settings) do
    case get_in(settings.hooks.runner || %{}, ["distribution"]) do
      distribution when is_binary(distribution) ->
        case String.trim(distribution) do
          "" -> {:error, :wsl_distribution_required}
          value -> {:ok, value}
        end

      _ ->
        {:error, :wsl_distribution_required}
    end
  end

  defp windows_path_to_wsl(wsl, distribution, path, environment) do
    case System.cmd(
           wsl,
           ["-d", distribution, "--exec", "/usr/bin/wslpath", "-a", "-u", Path.expand(path)],
           env: helper_process_env(environment.system_cmd_env),
           stderr_to_stdout: true
         ) do
      {output, 0} -> parse_wsl_path(output, path)
      {output, status} -> {:error, {:wslpath_failed, path, status, sanitize_output(output)}}
    end
  end

  defp parse_wsl_path(output, original_path) do
    candidate =
      output
      |> sanitize_output()
      |> String.split(~r/\R/u, trim: true)
      |> Enum.reverse()
      |> Enum.find(&String.starts_with?(&1, "/"))

    case candidate do
      path when is_binary(path) -> {:ok, path}
      _ -> {:error, {:invalid_wslpath_output, original_path, sanitize_output(output)}}
    end
  end

  defp forwarded_wsl_keys(settings, environment) do
    configured =
      settings.hooks.environment_allowlist ++ Map.keys(settings.hooks.environment_from)

    configured
    |> Enum.map(&String.upcase/1)
    |> Enum.reject(
      &(&1 in [
          "PATH",
          "SYSTEMROOT",
          "WINDIR",
          "COMSPEC",
          "PATHEXT",
          "WSLENV",
          "SYMPHONY_WSL_BINARY",
          "SYMPHONY_WSL_BINARY_SHA256"
        ])
    )
    |> Enum.filter(&Map.has_key?(environment.values, &1))
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp put_system_cmd_env(environment, key, value) do
    environment
    |> Enum.reject(fn {existing_key, _existing_value} -> String.upcase(existing_key) == String.upcase(key) end)
    |> Kernel.++([{key, value}])
  end

  defp wsl_process_env(environment) do
    bootstrap_keys = ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LOCALAPPDATA", "USERPROFILE"]

    Enum.reduce(bootstrap_keys, environment, fn key, acc ->
      case System.get_env(key) do
        value when is_binary(value) and value != "" -> put_system_cmd_env(acc, key, value)
        _ -> acc
      end
    end)
    |> put_system_cmd_env("WSL_UTF8", "1")
  end

  defp sanitize_output(output) do
    output
    |> IO.iodata_to_binary()
    |> String.replace(<<0>>, "")
    |> String.trim()
    |> then(fn value ->
      if byte_size(value) > 2_048, do: binary_part(value, 0, 2_048) <> "...<truncated>", else: value
    end)
  end

  defp helper_process_env(environment) do
    environment
    |> put_system_cmd_env("GH_TOKEN", nil)
    |> put_system_cmd_env("GITHUB_TOKEN", nil)
    |> wsl_process_env()
  end

  defp remove_empty_canary_sibling(path, expected_identity) do
    with {:ok, canonical} <- SymphonyElixir.PathSafety.canonicalize_no_links(path),
         true <- canonical == Path.expand(path) || {:error, {:hook_canary_sibling_path_changed, path, canonical}},
         {:ok, ^expected_identity} <- SymphonyElixir.PathSafety.identity(path),
         {:ok, []} <- File.ls(path),
         :ok <- File.rmdir(path) do
      :ok
    else
      {:ok, changed_identity} when is_map(changed_identity) ->
        {:error, {:hook_canary_sibling_identity_changed, path, expected_identity, changed_identity}}

      {:ok, entries} when is_list(entries) ->
        {:error, {:hook_canary_sibling_not_empty, path, entries}}

      {:error, reason} ->
        {:error, {:hook_canary_sibling_cleanup_refused, path, reason}}

      false ->
        {:error, {:hook_canary_sibling_cleanup_refused, path, :validation_failed}}
    end
  end

  defp shell_escape(value) when is_binary(value) do
    "'" <> String.replace(value, "'", "'\"'\"'") <> "'"
  end
end
