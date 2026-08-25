defmodule SymphonyElixir.HardIsolation do
  @moduledoc """
  Validation and capability contract for the opt-in restricted execution profile.

  The profile is enabled by `hooks.runner.kind: wsl2_mount_namespace`. Once enabled,
  every required control is fail-closed; there is no host-shell or inherited-environment
  fallback.
  """

  alias SymphonyElixir.Config.Schema
  alias SymphonyElixir.EnvironmentPolicy

  @capabilities [
    "runtime_workspace_sandbox_merge_v1",
    "restricted_lifecycle_hooks_v1",
    "worker_environment_allowlist_v1",
    "tracker_project_mutation_allowlist_v1",
    "parser_preflight_v1",
    "clone_local_tmp_v1"
  ]
  @github_source "SYMPHONY_FASTPATH_GITHUB_TOKEN"
  @required_github_children MapSet.new(["GITHUB_TOKEN", "GH_TOKEN"])
  @worker_environment_allowlist MapSet.new(["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "CODEX_HOME"])
  @hook_environment_allowlist MapSet.new(["PATH"])
  @lifecycle_hook_fields [:after_create, :before_run, :after_run, :before_remove]

  @spec capabilities() :: [String.t()]
  def capabilities, do: @capabilities

  @spec enabled?(Schema.t()) :: boolean()
  def enabled?(%Schema{} = settings), do: Schema.hard_isolation?(settings)

  @spec validate_settings(Schema.t(), :runtime | :preflight) :: :ok | {:error, term()}
  def validate_settings(settings, mode \\ :runtime)

  def validate_settings(%Schema{} = settings, :runtime) do
    if enabled?(settings) do
      {:error, {:worker_read_isolation_gate_blocked, :external_sandbox_with_low_privilege_identity_or_container_required}}
    else
      :ok
    end
  end

  def validate_settings(%Schema{} = settings, :preflight) do
    if enabled?(settings) do
      probe_workspace = Path.join(settings.workspace.root, "__symphony_preflight_issue__")

      with :ok <- validate_runner(settings),
           :ok <- validate_tracker_scope(settings),
           :ok <- validate_worker_scope(settings),
           :ok <- validate_hooks(settings),
           :ok <- validate_codex(settings),
           {:ok, _worker_env} <- EnvironmentPolicy.resolve_preflight(settings, :worker, probe_workspace),
           {:ok, _hook_env} <- EnvironmentPolicy.resolve_preflight(settings, :hook, probe_workspace),
           {:ok, _policy} <- Schema.resolve_runtime_turn_sandbox_policy(settings, probe_workspace) do
        :ok
      end
    else
      :ok
    end
  end

  @spec validate_workspace(Schema.t(), Path.t(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def validate_workspace(%Schema{} = settings, workspace, opts \\ []) when is_binary(workspace) do
    allow_missing_leaf = Keyword.get(opts, :allow_missing_leaf, false)

    with {:ok, canonical_root} <-
           SymphonyElixir.PathSafety.canonicalize_no_links(settings.workspace.root),
         {:ok, canonical_workspace} <-
           SymphonyElixir.PathSafety.canonicalize_no_links(workspace,
             allow_missing_leaf: allow_missing_leaf
           ),
         :ok <- require_direct_issue_child(canonical_root, canonical_workspace),
         :ok <- require_guid_leaf(canonical_workspace),
         {:ok, root_identity} <- SymphonyElixir.PathSafety.identity(canonical_root),
         {:ok, issue_identity} <- maybe_issue_identity(canonical_workspace, allow_missing_leaf) do
      {:ok,
       %{
         root: canonical_root,
         issue: canonical_workspace,
         tmp: Path.join(canonical_workspace, ".tmp"),
         root_identity: root_identity,
         issue_identity: issue_identity
       }}
    end
  end

  @spec authorize_tracker_mutation(Schema.t(), term()) :: {:ok, String.t()} | {:error, term()}
  def authorize_tracker_mutation(%Schema{} = settings, issue_or_id) do
    allowlist = settings.tracker.mutation_project_allowlist

    case {allowlist, mutation_target(issue_or_id)} do
      {[], {:ok, issue_id, _project_slug}} ->
        {:ok, issue_id}

      {[], {:legacy, issue_id}} ->
        {:ok, issue_id}

      {allowed, {:ok, issue_id, project_slug}} ->
        if project_slug in allowed do
          {:ok, issue_id}
        else
          {:error, {:tracker_mutation_project_denied, project_slug, allowed}}
        end

      {_allowed, {:legacy, _issue_id}} ->
        {:error, :tracker_mutation_project_scope_required}

      {_allowed, :error} ->
        {:error, :invalid_tracker_mutation_target}
    end
  end

  defp mutation_target(%{id: issue_id, project_slug: project_slug})
       when is_binary(issue_id) and is_binary(project_slug),
       do: {:ok, issue_id, project_slug}

  defp mutation_target(%{"id" => issue_id, "project_slug" => project_slug})
       when is_binary(issue_id) and is_binary(project_slug),
       do: {:ok, issue_id, project_slug}

  defp mutation_target(issue_id) when is_binary(issue_id), do: {:legacy, issue_id}
  defp mutation_target(_issue_or_id), do: :error

  defp maybe_issue_identity(workspace, true) do
    if File.exists?(workspace), do: SymphonyElixir.PathSafety.identity(workspace), else: {:ok, nil}
  end

  defp maybe_issue_identity(workspace, false), do: SymphonyElixir.PathSafety.identity(workspace)

  defp validate_runner(settings) do
    runner = settings.hooks.runner || %{}

    cond do
      Map.get(runner, "kind") != "wsl2_mount_namespace" ->
        {:error, {:unsafe_hook_runner, :wsl2_mount_namespace_required}}

      not nonblank?(Map.get(runner, "distribution")) ->
        {:error, {:unsafe_hook_runner, :wsl_distribution_required}}

      settings.worker.ssh_hosts != [] ->
        {:error, {:unsafe_hook_runner, :ssh_workers_not_supported}}

      true ->
        :ok
    end
  end

  defp validate_tracker_scope(settings) do
    expected = [settings.tracker.project_slug]

    cond do
      not nonblank?(settings.tracker.project_slug) ->
        {:error, :missing_linear_project_slug}

      settings.tracker.mutation_project_allowlist != expected ->
        {:error, {:unsafe_tracker_mutation_allowlist, settings.tracker.mutation_project_allowlist, expected}}

      not Enum.any?(settings.tracker.required_labels, &(String.downcase(String.trim(&1)) == "symphony")) ->
        {:error, {:unsafe_tracker_routing, :symphony_label_required}}

      true ->
        :ok
    end
  end

  defp validate_worker_scope(settings) do
    repositories = settings.worker.github_repository_allowlist

    cond do
      length(repositories) != 1 ->
        {:error, {:unsafe_github_repository_allowlist, repositories}}

      not valid_repository?(List.first(repositories)) ->
        {:error, {:unsafe_github_repository_allowlist, repositories}}

      true ->
        with :ok <- validate_environment_allowlist(settings.worker.environment_allowlist, @worker_environment_allowlist, :worker),
             :ok <- validate_environment_allowlist(settings.hooks.environment_allowlist, @hook_environment_allowlist, :hook),
             :ok <- validate_github_environment_mapping(settings.worker.environment_from, :worker),
             :ok <- validate_github_environment_mapping(settings.hooks.environment_from, :hook) do
          :ok
        end
    end
  end

  defp validate_environment_allowlist(actual, expected, scope) do
    normalized = actual |> Enum.map(&String.upcase/1) |> MapSet.new()

    if normalized == expected do
      :ok
    else
      {:error, {:unsafe_environment_allowlist, scope, %{actual: normalized |> MapSet.to_list() |> Enum.sort(), expected: expected |> MapSet.to_list() |> Enum.sort()}}}
    end
  end

  defp validate_hooks(settings) do
    missing =
      Enum.reject(@lifecycle_hook_fields, fn field ->
        settings.hooks |> Map.get(field) |> nonblank?()
      end)

    case missing do
      [] -> :ok
      fields -> {:error, {:unsafe_hook_runner, {:missing_lifecycle_hooks, fields}}}
    end
  end

  defp validate_codex(settings) do
    command = settings.codex.command || ""
    normalized_command = command |> String.replace(~r/\s+/, " ") |> String.downcase()

    cond do
      settings.codex.thread_sandbox != "workspace-write" ->
        {:error, {:unsafe_thread_sandbox, settings.codex.thread_sandbox}}

      String.contains?(normalized_command, "danger-full-access") ->
        {:error, {:unsafe_codex_command, :danger_full_access}}

      String.contains?(normalized_command, "shell_environment_policy.inherit=all") ->
        {:error, {:unsafe_codex_command, :inherit_all}}

      true ->
        :ok
    end
  end

  defp validate_github_environment_mapping(mapping, scope) do
    normalized =
      Map.new(mapping, fn {child, parent} ->
        {String.upcase(child), String.upcase(parent)}
      end)

    child_names = normalized |> Map.keys() |> MapSet.new()
    source_names = normalized |> Map.values() |> MapSet.new()

    cond do
      child_names != @required_github_children ->
        {:error, {:unsafe_github_environment_mapping, scope, :required_child_names}}

      source_names != MapSet.new([@github_source]) ->
        {:error, {:unsafe_github_environment_mapping, scope, :dedicated_source_required}}

      true ->
        :ok
    end
  end

  defp require_direct_issue_child(root, workspace) do
    cond do
      String.match?(workspace, ~r/\s/u) ->
        {:error, {:unsafe_preflight_workspace, :whitespace_not_supported, workspace}}

      workspace == root ->
        {:error, {:unsafe_preflight_workspace, :workspace_root}}

      Path.dirname(workspace) != root ->
        {:error, {:unsafe_preflight_workspace, :not_direct_issue_child, workspace, root}}

      true ->
        :ok
    end
  end

  defp require_guid_leaf(workspace) do
    leaf = Path.basename(workspace)

    if String.match?(
         leaf,
         ~r/(?:^|[-_.])(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i
       ) do
      :ok
    else
      {:error, {:unsafe_workspace_leaf, :guid_required, leaf}}
    end
  end

  defp nonblank?(value) when is_binary(value), do: String.trim(value) != ""
  defp nonblank?(_value), do: false

  defp valid_repository?(value) when is_binary(value) do
    String.match?(value, ~r/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/)
  end

  defp valid_repository?(_value), do: false
end
