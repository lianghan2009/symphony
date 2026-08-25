defmodule SymphonyElixir.Preflight do
  @moduledoc """
  Parser-backed, non-starting validation for a concrete disposable issue workspace.
  """

  alias SymphonyElixir.Config.Schema
  alias SymphonyElixir.{EnvironmentPolicy, HardIsolation, HookRunner, Workflow}

  @forbidden_secret_names ["LINEAR_API_KEY", "LINEAR_ASSIGNEE", "SYMPHONY_FASTPATH_GITHUB_TOKEN"]

  @type report :: map()

  @spec hard_isolation_workflow?(Path.t()) :: boolean()
  def hard_isolation_workflow?(workflow_path) when is_binary(workflow_path) do
    with true <- File.regular?(workflow_path),
         {:ok, %{config: raw_config}} <- Workflow.load(workflow_path),
         {:ok, settings} <- Schema.parse(raw_config, resolve_secrets: false) do
      HardIsolation.enabled?(settings)
    else
      _ -> false
    end
  end

  @spec run(Path.t(), Path.t()) :: {:ok, report()} | {:error, term()}
  def run(workflow_path, workspace)
      when is_binary(workflow_path) and is_binary(workspace) do
    expanded_workflow_path = Path.expand(workflow_path)

    with :ok <- require_secret_free_process_environment(),
         :ok <- require_runtime_not_started(),
         true <- File.regular?(expanded_workflow_path) || {:error, :workflow_file_not_found},
         {:ok, workflow_sha256} <- required_workflow_sha256(),
         {:ok, %{config: raw_config}} <-
           Workflow.load_verified(expanded_workflow_path, workflow_sha256),
         {:ok, settings} <- Schema.parse(raw_config, resolve_secrets: false),
         :ok <- validate_base_settings(settings),
         true <- HardIsolation.enabled?(settings) || {:error, :hard_isolation_required},
         :ok <- HardIsolation.validate_settings(settings, :preflight),
         {:ok, workspace_paths} <- HardIsolation.validate_workspace(settings, workspace),
         {:ok, resolved_turn_policy} <-
           Schema.resolve_runtime_turn_sandbox_policy(settings, workspace_paths.issue),
         {:ok, worker_environment} <-
           EnvironmentPolicy.resolve_preflight(settings, :worker, workspace_paths.issue),
         {:ok, hook_environment} <-
           EnvironmentPolicy.resolve_preflight(settings, :hook, workspace_paths.issue),
         :ok <- EnvironmentPolicy.prepare_clone_local_files(worker_environment),
         :ok <- HookRunner.validate_runtime_dependencies(settings),
         {:ok, lifecycle_isolation} <- HookRunner.verify_isolation(settings, workspace_paths.issue),
         :ok <- require_runtime_not_started() do
      {:ok,
       build_report(
         expanded_workflow_path,
         settings,
         workspace_paths,
         resolved_turn_policy,
         worker_environment,
         hook_environment,
         lifecycle_isolation
       )}
    else
      false -> {:error, :preflight_validation_failed}
      {:error, reason} -> {:error, reason}
    end
  end

  defp validate_base_settings(settings) do
    cond do
      settings.tracker.kind != "linear" ->
        {:error, {:unsupported_tracker_kind, settings.tracker.kind}}

      not nonblank?(settings.tracker.project_slug) ->
        {:error, :missing_linear_project_slug}

      true ->
        :ok
    end
  end

  defp build_report(
         workflow_path,
         settings,
         workspace,
         resolved_turn_policy,
         worker_environment,
         hook_environment,
         lifecycle_isolation
       ) do
    %{
      schema_version: 1,
      ok: true,
      mode: "preflight",
      orchestrator_started: false,
      worker_started: false,
      tracker_initialized: false,
      application_started: false,
      runtime_gate: %{
        ready: false,
        user_credential_read_isolation: false,
        required_execution_profile: "externalSandbox_with_low_privilege_identity_or_container",
        codex_protocol_capability_locked: false
      },
      no_start: %{
        symphony_application_started: false,
        supervisor_registered: false,
        orchestrator_registered: false,
        tracker_client_initialized: false,
        configured_hook_commands_executed: false
      },
      capabilities: HardIsolation.capabilities(),
      workflow_path: workflow_path,
      tracker: %{
        endpoint: settings.tracker.endpoint,
        api_key_reference: settings.tracker.api_key,
        project_id: settings.tracker.project_id,
        project_slug: settings.tracker.project_slug,
        mutation_project_allowlist: settings.tracker.mutation_project_allowlist,
        required_labels: settings.tracker.required_labels
      },
      github: %{
        repository_allowlist: settings.worker.github_repository_allowlist
      },
      server: %{
        port: settings.server.port
      },
      workspace: workspace,
      sandbox: %{
        permission_profile: settings.codex.permission_profile,
        legacy_thread_sandbox: settings.codex.thread_sandbox,
        legacy_turn_sandbox_policy: resolved_turn_policy
      },
      hooks: %{
        runner_kind: get_in(settings.hooks.runner, ["kind"]),
        distribution: get_in(settings.hooks.runner, ["distribution"]),
        all_lifecycle_hooks_restricted: true,
        lifecycle_isolation: lifecycle_isolation,
        responsibilities: [
          "clone_and_path_gate",
          "credential_gate",
          "clone_local_tmp",
          "read_only_checks"
        ],
        windows_venv_created_by_hook: false,
        windows_venv_created_inside_codex_turn_sandbox: true
      },
      environment: %{
        worker_linear_api_key_visible: EnvironmentPolicy.linear_api_key_visible?(worker_environment),
        hook_linear_api_key_visible: EnvironmentPolicy.linear_api_key_visible?(hook_environment),
        preflight_secrets_loaded: false,
        process_secret_names_visible: [],
        keys_are_static_contract: true,
        worker_keys: EnvironmentPolicy.configured_child_key_names(settings, :worker, worker_environment),
        hook_keys: EnvironmentPolicy.configured_child_key_names(settings, :hook, hook_environment),
        worker_tmp: tmp_values(worker_environment.tmp),
        hook_tmp: tmp_values(hook_environment.tmp),
        worker_isolation: worker_environment.isolation,
        hook_isolation: hook_environment.isolation
      }
    }
  end

  defp required_workflow_sha256 do
    with "1" <- System.get_env("SYMPHONY_REQUIRE_HARD_ISOLATION"),
         value when is_binary(value) <- System.get_env("SYMPHONY_WORKFLOW_SHA256"),
         true <- String.match?(value, ~r/^[0-9a-f]{64}$/) do
      {:ok, value}
    else
      _ -> {:error, :locked_workflow_digest_required_for_preflight}
    end
  end

  defp tmp_values(tmp) do
    %{"TMP" => tmp, "TEMP" => tmp, "TMPDIR" => tmp}
  end

  defp require_secret_free_process_environment do
    visible =
      System.get_env()
      |> Map.keys()
      |> Enum.map(&String.upcase/1)
      |> Enum.filter(fn name ->
        name in @forbidden_secret_names or String.starts_with?(name, "GH_") or
          String.starts_with?(name, "GITHUB_")
      end)
      |> Enum.sort()

    case visible do
      [] -> :ok
      names -> {:error, {:preflight_secret_environment_not_scrubbed, names}}
    end
  end

  defp require_runtime_not_started do
    application_started =
      Application.started_applications()
      |> Enum.any?(fn {application, _description, _version} ->
        application == :symphony_elixir
      end)

    supervisor_registered = is_pid(Process.whereis(SymphonyElixir.Supervisor))
    orchestrator_registered = is_pid(Process.whereis(SymphonyElixir.Orchestrator))

    if application_started or supervisor_registered or orchestrator_registered do
      {:error,
       {:preflight_runtime_was_started,
        %{
          application_started: application_started,
          supervisor_registered: supervisor_registered,
          orchestrator_registered: orchestrator_registered
        }}}
    else
      :ok
    end
  end

  defp nonblank?(value) when is_binary(value), do: String.trim(value) != ""
  defp nonblank?(_value), do: false
end
