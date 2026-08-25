defmodule SymphonyElixir.Config do
  @moduledoc """
  Runtime configuration loaded from `WORKFLOW.md`.
  """

  alias SymphonyElixir.Config.Schema
  alias SymphonyElixir.HardIsolation
  alias SymphonyElixir.Workflow

  @default_prompt_template """
  You are working on a Linear issue.

  Identifier: {{ issue.identifier }}
  Title: {{ issue.title }}

  Body:
  {% if issue.description %}
  {{ issue.description }}
  {% else %}
  No description provided.
  {% endif %}
  """

  @type codex_runtime_settings :: %{
          approval_policy: String.t() | map(),
          thread_sandbox: String.t() | nil,
          turn_sandbox_policy: map() | nil,
          permission_profile: map() | nil
        }

  @spec settings(keyword()) :: {:ok, Schema.t()} | {:error, term()}
  def settings(opts \\ []) when is_list(opts) do
    case current_workflow() do
      {:ok, %{config: config}} when is_map(config) ->
        Schema.parse(config, opts)

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec settings!() :: Schema.t()
  def settings! do
    case settings() do
      {:ok, settings} ->
        settings

      {:error, reason} ->
        raise ArgumentError, message: format_config_error(reason)
    end
  end

  @doc """
  Performs the side-effect-free runtime admission check.

  Secret references remain unresolved while the hard-isolation profile is identified,
  so a blocked runtime cannot read tracker credentials before refusing to start.
  """
  @spec runtime_admission() :: :ok | {:error, term()}
  def runtime_admission do
    with {:ok, settings} <- settings(resolve_secrets: false),
         :ok <- validate_required_hard_isolation(settings) do
      HardIsolation.validate_settings(settings, :runtime)
    end
  end

  defp current_workflow do
    if hard_isolation_required?() do
      with {:ok, expected_sha256} <- required_workflow_sha256() do
        Workflow.load_verified(Workflow.workflow_file_path(), expected_sha256)
      end
    else
      Workflow.current()
    end
  end

  defp validate_required_hard_isolation(settings) do
    if hard_isolation_required?() and not HardIsolation.enabled?(settings) do
      {:error, :hard_isolation_required_by_process}
    else
      :ok
    end
  end

  defp hard_isolation_required? do
    System.get_env("SYMPHONY_REQUIRE_HARD_ISOLATION") == "1"
  end

  defp required_workflow_sha256 do
    case System.get_env("SYMPHONY_WORKFLOW_SHA256") do
      value when is_binary(value) ->
        if String.match?(value, ~r/^[0-9a-f]{64}$/) do
          {:ok, value}
        else
          {:error, :invalid_required_workflow_sha256}
        end

      _ ->
        {:error, :required_workflow_sha256_missing}
    end
  end

  @spec max_concurrent_agents_for_state(term()) :: pos_integer()
  def max_concurrent_agents_for_state(state_name) when is_binary(state_name) do
    config = settings!()

    Map.get(
      config.agent.max_concurrent_agents_by_state,
      Schema.normalize_issue_state(state_name),
      config.agent.max_concurrent_agents
    )
  end

  def max_concurrent_agents_for_state(_state_name), do: settings!().agent.max_concurrent_agents

  @spec codex_turn_sandbox_policy(Path.t() | nil) :: map()
  def codex_turn_sandbox_policy(workspace \\ nil) do
    case Schema.resolve_runtime_turn_sandbox_policy(settings!(), workspace) do
      {:ok, policy} ->
        policy

      {:error, reason} ->
        raise ArgumentError, message: "Invalid codex turn sandbox policy: #{inspect(reason)}"
    end
  end

  @spec workflow_prompt() :: String.t()
  def workflow_prompt do
    case workflow_prompt_result() do
      {:ok, prompt} ->
        prompt

      {:error, reason} ->
        if hard_isolation_required?() do
          raise ArgumentError, message: format_config_error(reason)
        end

        @default_prompt_template
    end
  end

  @spec workflow_prompt_result() :: {:ok, String.t()} | {:error, term()}
  def workflow_prompt_result do
    case current_workflow() do
      {:ok, %{prompt_template: prompt}} ->
        {:ok, if(String.trim(prompt) == "", do: @default_prompt_template, else: prompt)}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec server_port() :: non_neg_integer() | nil
  def server_port do
    case Application.get_env(:symphony_elixir, :server_port_override) do
      port when is_integer(port) and port >= 0 -> port
      _ -> settings!().server.port
    end
  end

  @spec validate!() :: :ok | {:error, term()}
  def validate! do
    with :ok <- runtime_admission(),
         {:ok, settings} <- settings() do
      validate_semantics(settings)
    end
  end

  @spec codex_runtime_settings(Path.t() | nil, keyword()) ::
          {:ok, codex_runtime_settings()} | {:error, term()}
  def codex_runtime_settings(workspace \\ nil, opts \\ []) do
    with {:ok, settings} <- settings() do
      with {:ok, turn_sandbox_policy} <-
             Schema.resolve_runtime_turn_sandbox_policy(settings, workspace, opts) do
        {:ok,
         %{
           approval_policy: settings.codex.approval_policy,
           thread_sandbox: settings.codex.thread_sandbox,
           turn_sandbox_policy: turn_sandbox_policy,
           permission_profile: settings.codex.permission_profile
         }}
      end
    end
  end

  defp validate_semantics(settings) do
    cond do
      is_nil(settings.tracker.kind) ->
        {:error, :missing_tracker_kind}

      settings.tracker.kind not in ["linear", "memory"] ->
        {:error, {:unsupported_tracker_kind, settings.tracker.kind}}

      settings.tracker.kind == "linear" and not is_binary(settings.tracker.api_key) ->
        {:error, :missing_linear_api_token}

      settings.tracker.kind == "linear" and not is_binary(settings.tracker.project_slug) ->
        {:error, :missing_linear_project_slug}

      true ->
        HardIsolation.validate_settings(settings)
    end
  end

  defp format_config_error(reason) do
    case reason do
      {:invalid_workflow_config, message} ->
        "Invalid WORKFLOW.md config: #{message}"

      {:missing_workflow_file, path, raw_reason} ->
        "Missing WORKFLOW.md at #{path}: #{inspect(raw_reason)}"

      {:workflow_parse_error, raw_reason} ->
        "Failed to parse WORKFLOW.md: #{inspect(raw_reason)}"

      :workflow_front_matter_not_a_map ->
        "Failed to parse WORKFLOW.md: workflow front matter must decode to a map"

      other ->
        "Invalid WORKFLOW.md config: #{inspect(other)}"
    end
  end
end
