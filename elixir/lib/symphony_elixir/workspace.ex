defmodule SymphonyElixir.Workspace do
  @moduledoc """
  Creates isolated per-issue workspaces for parallel Codex agents.
  """

  require Logger
  alias SymphonyElixir.{Config, HardIsolation, HookRunner, PathSafety, Redaction, SSH}

  @remote_workspace_marker "__SYMPHONY_WORKSPACE__"

  @type worker_host :: String.t() | nil

  @spec create_for_issue(map() | String.t() | nil, worker_host()) ::
          {:ok, Path.t()} | {:error, term()}
  def create_for_issue(issue_or_identifier, worker_host \\ nil) do
    with :ok <- Config.runtime_admission() do
      do_create_for_issue(issue_or_identifier, worker_host)
    end
  end

  defp do_create_for_issue(issue_or_identifier, worker_host) do
    issue_context = issue_context(issue_or_identifier)

    try do
      safe_id = safe_identifier(issue_context.issue_identifier)

      with {:ok, workspace} <- workspace_path_for_issue(safe_id, worker_host),
           :ok <- validate_workspace_path(workspace, worker_host),
           {:ok, workspace, created?} <- ensure_workspace(workspace, worker_host),
           :ok <- maybe_run_after_create_hook(workspace, issue_context, created?, worker_host) do
        {:ok, workspace}
      end
    rescue
      error in [ArgumentError, ErlangError, File.Error] ->
        Logger.error("Workspace creation failed #{issue_log_context(issue_context)} worker_host=#{worker_host_for_log(worker_host)} error=#{Exception.message(error)}")
        {:error, error}
    end
  end

  defp ensure_workspace(workspace, nil) do
    if HardIsolation.enabled?(Config.settings!()) do
      ensure_hard_isolation_workspace(workspace)
    else
      ensure_legacy_workspace(workspace)
    end
  end

  defp ensure_workspace(workspace, worker_host) when is_binary(worker_host),
    do: ensure_remote_workspace(workspace, worker_host)

  defp ensure_legacy_workspace(workspace) do
    cond do
      File.dir?(workspace) ->
        {:ok, workspace, false}

      File.exists?(workspace) ->
        File.rm_rf!(workspace)
        create_workspace(workspace)

      true ->
        create_workspace(workspace)
    end
  end

  defp ensure_hard_isolation_workspace(workspace) do
    cond do
      File.dir?(workspace) ->
        {:ok, workspace, false}

      File.exists?(workspace) ->
        {:error, {:hard_isolation_workspace_path_occupied, workspace}}

      true ->
        with :ok <- File.mkdir(workspace),
             :ok <- validate_workspace_path(workspace, nil) do
          {:ok, workspace, true}
        end
    end
  end

  defp ensure_remote_workspace(workspace, worker_host) do
    script =
      [
        "set -eu",
        remote_shell_assign("workspace", workspace),
        "if [ -d \"$workspace\" ]; then",
        "  created=0",
        "elif [ -e \"$workspace\" ]; then",
        "  rm -rf \"$workspace\"",
        "  mkdir -p \"$workspace\"",
        "  created=1",
        "else",
        "  mkdir -p \"$workspace\"",
        "  created=1",
        "fi",
        "cd \"$workspace\"",
        "printf '%s\\t%s\\t%s\\n' '#{@remote_workspace_marker}' \"$created\" \"$(pwd -P)\""
      ]
      |> Enum.reject(&(&1 == ""))
      |> Enum.join("\n")

    case run_remote_command(worker_host, script, Config.settings!().hooks.timeout_ms) do
      {:ok, {output, 0}} ->
        parse_remote_workspace_output(output)

      {:ok, {output, status}} ->
        {:error, {:workspace_prepare_failed, worker_host, status, Redaction.redact(output)}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp create_workspace(workspace) do
    File.rm_rf!(workspace)
    File.mkdir_p!(workspace)
    {:ok, workspace, true}
  end

  @spec remove(Path.t()) :: {:ok, [String.t()]} | {:error, term(), String.t()}
  def remove(workspace), do: remove(workspace, nil)

  @spec remove(Path.t(), worker_host()) :: {:ok, [String.t()]} | {:error, term(), String.t()}
  def remove(workspace, nil) do
    case Config.runtime_admission() do
      :ok -> do_remove_local(workspace)
      {:error, reason} -> {:error, {:runtime_admission_refused, reason}, ""}
    end
  end

  def remove(workspace, worker_host) when is_binary(worker_host) do
    with :ok <- Config.runtime_admission(),
         :ok <- reject_hard_isolation_remote(worker_host) do
      do_remove_remote(workspace, worker_host)
    else
      {:error, reason} -> {:error, {:runtime_admission_refused, reason}, ""}
    end
  end

  defp do_remove_local(workspace) do
    case File.exists?(workspace) do
      true ->
        if HardIsolation.enabled?(Config.settings!()) do
          remove_hard_isolation_workspace(workspace)
        else
          case validate_workspace_path(workspace, nil) do
            :ok ->
              maybe_run_before_remove_hook(workspace, nil)
              File.rm_rf(workspace)

            {:error, reason} ->
              {:error, reason, ""}
          end
        end

      false ->
        {:ok, []}
    end
  end

  defp do_remove_remote(workspace, worker_host) do
    maybe_run_before_remove_hook(workspace, worker_host)

    script =
      [
        remote_shell_assign("workspace", workspace),
        "rm -rf \"$workspace\""
      ]
      |> Enum.join("\n")

    case run_remote_command(worker_host, script, Config.settings!().hooks.timeout_ms) do
      {:ok, {_output, 0}} ->
        {:ok, []}

      {:ok, {output, status}} ->
        {:error, {:workspace_remove_failed, worker_host, status, Redaction.redact(output)}, ""}

      {:error, reason} ->
        {:error, reason, ""}
    end
  end

  defp remove_hard_isolation_workspace(workspace) do
    with :ok <- validate_workspace_path(workspace, nil),
         {:ok, identity_before_hook} <- PathSafety.identity(workspace),
         :ok <- maybe_run_before_remove_hook(workspace, nil),
         :ok <- validate_workspace_path(workspace, nil),
         {:ok, ^identity_before_hook} <- PathSafety.identity(workspace) do
      {:error, {:hard_isolation_manual_cleanup_required, workspace}, ""}
    else
      {:ok, changed_identity} ->
        {:error, {:workspace_identity_changed_before_delete, changed_identity}, ""}

      {:error, reason} ->
        {:error, reason, ""}
    end
  end

  @spec remove_issue_workspaces(term()) :: :ok | {:error, term()}
  def remove_issue_workspaces(identifier), do: remove_issue_workspaces(identifier, nil)

  @spec remove_issue_workspaces(term(), worker_host()) :: :ok | {:error, term()}
  def remove_issue_workspaces(identifier, worker_host) do
    with :ok <- Config.runtime_admission() do
      do_remove_issue_workspaces(identifier, worker_host)
    end
  end

  defp do_remove_issue_workspaces(identifier, worker_host)
       when is_binary(identifier) and is_binary(worker_host) do
    safe_id = safe_identifier(identifier)

    case workspace_path_for_issue(safe_id, worker_host) do
      {:ok, workspace} -> remove(workspace, worker_host)
      {:error, _reason} -> :ok
    end

    :ok
  end

  defp do_remove_issue_workspaces(identifier, nil) when is_binary(identifier) do
    safe_id = safe_identifier(identifier)

    case Config.settings!().worker.ssh_hosts do
      [] ->
        case workspace_path_for_issue(safe_id, nil) do
          {:ok, workspace} -> remove(workspace, nil)
          {:error, _reason} -> :ok
        end

      worker_hosts ->
        Enum.each(worker_hosts, &do_remove_issue_workspaces(identifier, &1))
    end

    :ok
  end

  defp do_remove_issue_workspaces(_identifier, _worker_host) do
    :ok
  end

  @spec run_before_run_hook(Path.t(), map() | String.t() | nil, worker_host()) ::
          :ok | {:error, term()}
  def run_before_run_hook(workspace, issue_or_identifier, worker_host \\ nil) when is_binary(workspace) do
    with :ok <- Config.runtime_admission() do
      do_run_before_run_hook(workspace, issue_or_identifier, worker_host)
    end
  end

  defp do_run_before_run_hook(workspace, issue_or_identifier, worker_host) do
    with :ok <- reject_hard_isolation_remote(worker_host) do
      issue_context = issue_context(issue_or_identifier)
      hooks = Config.settings!().hooks

      case hooks.before_run do
        nil ->
          :ok

        command ->
          run_hook(command, workspace, issue_context, "before_run", worker_host)
      end
    end
  end

  @spec run_after_run_hook(Path.t(), map() | String.t() | nil, worker_host()) ::
          :ok | {:error, term()}
  def run_after_run_hook(workspace, issue_or_identifier, worker_host \\ nil) when is_binary(workspace) do
    with :ok <- Config.runtime_admission() do
      do_run_after_run_hook(workspace, issue_or_identifier, worker_host)
    end
  end

  defp do_run_after_run_hook(workspace, issue_or_identifier, worker_host) do
    with :ok <- reject_hard_isolation_remote(worker_host) do
      issue_context = issue_context(issue_or_identifier)
      hooks = Config.settings!().hooks

      case hooks.after_run do
        nil ->
          :ok

        command ->
          run_hook(command, workspace, issue_context, "after_run", worker_host)
          |> ignore_hook_failure()
      end
    end
  end

  defp reject_hard_isolation_remote(nil), do: :ok

  defp reject_hard_isolation_remote(worker_host) when is_binary(worker_host) do
    if HardIsolation.enabled?(Config.settings!()) do
      {:error, {:restricted_remote_worker_not_supported, worker_host}}
    else
      :ok
    end
  end

  defp workspace_path_for_issue(safe_id, nil) when is_binary(safe_id) do
    settings = Config.settings!()
    leaf = if HardIsolation.enabled?(settings), do: guid_issue_leaf(settings, safe_id), else: safe_id
    workspace = Path.join(settings.workspace.root, leaf)

    if HardIsolation.enabled?(settings) do
      case HardIsolation.validate_workspace(settings, workspace, allow_missing_leaf: true) do
        {:ok, %{issue: issue}} -> {:ok, issue}
        {:error, reason} -> {:error, reason}
      end
    else
      PathSafety.canonicalize(workspace)
    end
  end

  defp workspace_path_for_issue(safe_id, worker_host) when is_binary(safe_id) and is_binary(worker_host) do
    if HardIsolation.enabled?(Config.settings!()) do
      {:error, {:restricted_remote_worker_not_supported, worker_host}}
    else
      {:ok, Path.join(Config.settings!().workspace.root, safe_id)}
    end
  end

  defp guid_issue_leaf(settings, safe_id) do
    suffix =
      :crypto.hash(:sha256, settings.tracker.project_slug <> ":" <> safe_id)
      |> binary_part(0, 16)
      |> Base.encode16(case: :lower)

    safe_id <> "--" <> suffix
  end

  defp safe_identifier(identifier) do
    String.replace(identifier || "issue", ~r/[^a-zA-Z0-9._-]/, "_")
  end

  defp maybe_run_after_create_hook(workspace, issue_context, created?, worker_host) do
    hooks = Config.settings!().hooks

    case created? do
      true ->
        case hooks.after_create do
          nil ->
            :ok

          command ->
            run_hook(command, workspace, issue_context, "after_create", worker_host)
        end

      false ->
        :ok
    end
  end

  defp maybe_run_before_remove_hook(workspace, nil) do
    hooks = Config.settings!().hooks

    case File.dir?(workspace) do
      true ->
        case hooks.before_remove do
          nil ->
            :ok

          command ->
            run_hook(
              command,
              workspace,
              %{issue_id: nil, issue_identifier: Path.basename(workspace)},
              "before_remove",
              nil
            )
            |> ignore_hook_failure()
        end

      false ->
        :ok
    end
  end

  defp maybe_run_before_remove_hook(workspace, worker_host) when is_binary(worker_host) do
    hooks = Config.settings!().hooks

    case hooks.before_remove do
      nil ->
        :ok

      command ->
        script =
          [
            remote_shell_assign("workspace", workspace),
            "if [ -d \"$workspace\" ]; then",
            "  cd \"$workspace\"",
            "  #{command}",
            "fi"
          ]
          |> Enum.join("\n")

        run_remote_command(worker_host, script, Config.settings!().hooks.timeout_ms)
        |> case do
          {:ok, {output, status}} ->
            handle_hook_command_result(
              {output, status},
              workspace,
              %{issue_id: nil, issue_identifier: Path.basename(workspace)},
              "before_remove"
            )

          {:error, {:workspace_hook_timeout, "before_remove", _timeout_ms} = reason} ->
            {:error, reason}

          {:error, reason} ->
            {:error, reason}
        end
        |> ignore_hook_failure()
    end
  end

  defp ignore_hook_failure(:ok), do: :ok
  defp ignore_hook_failure({:error, _reason}), do: :ok

  defp run_hook(command, workspace, issue_context, hook_name, nil) do
    timeout_ms = Config.settings!().hooks.timeout_ms

    Logger.info("Running workspace hook hook=#{hook_name} #{issue_log_context(issue_context)} workspace=#{workspace} worker_host=local")

    task =
      Task.async(fn ->
        HookRunner.run(command, workspace)
      end)

    case Task.yield(task, timeout_ms) do
      {:ok, cmd_result} ->
        handle_hook_command_result(cmd_result, workspace, issue_context, hook_name)

      nil ->
        Task.shutdown(task, :brutal_kill)

        Logger.warning("Workspace hook timed out hook=#{hook_name} #{issue_log_context(issue_context)} workspace=#{workspace} worker_host=local timeout_ms=#{timeout_ms}")

        {:error, {:workspace_hook_timeout, hook_name, timeout_ms}}
    end
  end

  defp run_hook(command, workspace, issue_context, hook_name, worker_host) when is_binary(worker_host) do
    timeout_ms = Config.settings!().hooks.timeout_ms

    Logger.info("Running workspace hook hook=#{hook_name} #{issue_log_context(issue_context)} workspace=#{workspace} worker_host=#{worker_host}")

    case run_remote_command(worker_host, "cd #{shell_escape(workspace)} && #{command}", timeout_ms) do
      {:ok, cmd_result} ->
        handle_hook_command_result(cmd_result, workspace, issue_context, hook_name)

      {:error, {:workspace_hook_timeout, ^hook_name, _timeout_ms} = reason} ->
        {:error, reason}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp handle_hook_command_result({_output, 0}, _workspace, _issue_id, _hook_name) do
    :ok
  end

  defp handle_hook_command_result({output, status}, workspace, issue_context, hook_name) do
    sanitized_output = sanitize_hook_output_for_log(output)

    Logger.warning("Workspace hook failed hook=#{hook_name} #{issue_log_context(issue_context)} workspace=#{workspace} status=#{status} output=#{inspect(sanitized_output)}")

    {:error, {:workspace_hook_failed, hook_name, status, Redaction.redact(sanitized_output)}}
  end

  defp sanitize_hook_output_for_log(output, max_bytes \\ 2_048) do
    binary_output = output |> IO.iodata_to_binary() |> Redaction.redact()

    case byte_size(binary_output) <= max_bytes do
      true ->
        binary_output

      false ->
        binary_part(binary_output, 0, max_bytes) <> "... (truncated)"
    end
  end

  defp validate_workspace_path(workspace, nil) when is_binary(workspace) do
    settings = Config.settings!()

    if HardIsolation.enabled?(settings) do
      case HardIsolation.validate_workspace(settings, workspace, allow_missing_leaf: not File.exists?(workspace)) do
        {:ok, %{issue: canonical_workspace}} ->
          if same_path?(canonical_workspace, workspace),
            do: :ok,
            else: {:error, {:workspace_identity_mismatch, workspace, canonical_workspace}}

        {:error, reason} ->
          {:error, reason}
      end
    else
      validate_legacy_workspace_path(workspace, settings)
    end
  end

  defp validate_workspace_path(workspace, worker_host)
       when is_binary(workspace) and is_binary(worker_host) do
    if HardIsolation.enabled?(Config.settings!()) do
      {:error, {:restricted_remote_worker_not_supported, worker_host}}
    else
      cond do
        String.trim(workspace) == "" ->
          {:error, {:workspace_path_unreadable, workspace, :empty}}

        String.contains?(workspace, ["\n", "\r", <<0>>]) ->
          {:error, {:workspace_path_unreadable, workspace, :invalid_characters}}

        true ->
          :ok
      end
    end
  end

  defp validate_legacy_workspace_path(workspace, settings) do
    expanded_workspace = Path.expand(workspace)
    expanded_root = Path.expand(settings.workspace.root)
    expanded_root_prefix = expanded_root <> "/"

    with {:ok, canonical_workspace} <- PathSafety.canonicalize(expanded_workspace),
         {:ok, canonical_root} <- PathSafety.canonicalize(expanded_root) do
      canonical_root_prefix = canonical_root <> "/"

      cond do
        canonical_workspace == canonical_root ->
          {:error, {:workspace_equals_root, canonical_workspace, canonical_root}}

        String.starts_with?(canonical_workspace <> "/", canonical_root_prefix) ->
          :ok

        String.starts_with?(expanded_workspace <> "/", expanded_root_prefix) ->
          {:error, {:workspace_symlink_escape, expanded_workspace, canonical_root}}

        true ->
          {:error, {:workspace_outside_root, canonical_workspace, canonical_root}}
      end
    else
      {:error, {:path_canonicalize_failed, path, reason}} ->
        {:error, {:workspace_path_unreadable, path, reason}}
    end
  end

  defp same_path?(left, right) do
    String.downcase(Path.expand(left)) == String.downcase(Path.expand(right))
  end

  defp remote_shell_assign(variable_name, raw_path)
       when is_binary(variable_name) and is_binary(raw_path) do
    [
      "#{variable_name}=#{shell_escape(raw_path)}",
      "case \"$#{variable_name}\" in",
      "  '~') #{variable_name}=\"$HOME\" ;;",
      "  '~/'*) " <> variable_name <> "=\"$HOME/${" <> variable_name <> "#~/}\" ;;",
      "esac"
    ]
    |> Enum.join("\n")
  end

  defp parse_remote_workspace_output(output) do
    lines = String.split(IO.iodata_to_binary(output), "\n", trim: true)

    payload =
      Enum.find_value(lines, fn line ->
        case String.split(line, "\t", parts: 3) do
          [@remote_workspace_marker, created, path] when created in ["0", "1"] and path != "" ->
            {created == "1", path}

          _ ->
            nil
        end
      end)

    case payload do
      {created?, workspace} when is_boolean(created?) and is_binary(workspace) ->
        {:ok, workspace, created?}

      _ ->
        {:error, {:workspace_prepare_failed, :invalid_output, output}}
    end
  end

  defp run_remote_command(worker_host, script, timeout_ms)
       when is_binary(worker_host) and is_binary(script) and is_integer(timeout_ms) and timeout_ms > 0 do
    task =
      Task.async(fn ->
        SSH.run(worker_host, script, stderr_to_stdout: true)
      end)

    case Task.yield(task, timeout_ms) do
      {:ok, result} ->
        result

      nil ->
        Task.shutdown(task, :brutal_kill)
        {:error, {:workspace_hook_timeout, "remote_command", timeout_ms}}
    end
  end

  defp shell_escape(value) when is_binary(value) do
    "'" <> String.replace(value, "'", "'\"'\"'") <> "'"
  end

  defp worker_host_for_log(nil), do: "local"
  defp worker_host_for_log(worker_host), do: worker_host

  defp issue_context(%{id: issue_id, identifier: identifier}) do
    %{
      issue_id: issue_id,
      issue_identifier: identifier || "issue"
    }
  end

  defp issue_context(identifier) when is_binary(identifier) do
    %{
      issue_id: nil,
      issue_identifier: identifier
    }
  end

  defp issue_context(_identifier) do
    %{
      issue_id: nil,
      issue_identifier: "issue"
    }
  end

  defp issue_log_context(%{issue_id: issue_id, issue_identifier: issue_identifier}) do
    "issue_id=#{issue_id || "n/a"} issue_identifier=#{issue_identifier || "issue"}"
  end
end
