defmodule SymphonyElixir.Tracker do
  @moduledoc """
  Adapter boundary for issue tracker reads and writes.
  """

  alias SymphonyElixir.Config

  @callback fetch_candidate_issues() :: {:ok, [term()]} | {:error, term()}
  @callback fetch_issues_by_states([String.t()]) :: {:ok, [term()]} | {:error, term()}
  @callback fetch_issue_states_by_ids([String.t()]) :: {:ok, [term()]} | {:error, term()}
  @callback create_comment(String.t() | map(), String.t()) :: :ok | {:error, term()}
  @callback update_issue_state(String.t() | map(), String.t()) :: :ok | {:error, term()}

  @spec fetch_candidate_issues() :: {:ok, [term()]} | {:error, term()}
  def fetch_candidate_issues do
    with :ok <- Config.runtime_admission() do
      adapter().fetch_candidate_issues()
    end
  end

  @spec fetch_issues_by_states([String.t()]) :: {:ok, [term()]} | {:error, term()}
  def fetch_issues_by_states(states) do
    with :ok <- Config.runtime_admission() do
      adapter().fetch_issues_by_states(states)
    end
  end

  @spec fetch_issue_states_by_ids([String.t()]) :: {:ok, [term()]} | {:error, term()}
  def fetch_issue_states_by_ids(issue_ids) do
    with :ok <- Config.runtime_admission() do
      adapter().fetch_issue_states_by_ids(issue_ids)
    end
  end

  @spec create_comment(String.t() | map(), String.t()) :: :ok | {:error, term()}
  def create_comment(issue_or_id, body) do
    with :ok <- Config.runtime_admission() do
      adapter().create_comment(issue_or_id, body)
    end
  end

  @spec update_issue_state(String.t() | map(), String.t()) :: :ok | {:error, term()}
  def update_issue_state(issue_or_id, state_name) do
    with :ok <- Config.runtime_admission() do
      adapter().update_issue_state(issue_or_id, state_name)
    end
  end

  @spec adapter() :: module()
  def adapter do
    case Config.settings(resolve_secrets: false) do
      {:ok, %{tracker: %{kind: "memory"}}} ->
        SymphonyElixir.Tracker.Memory

      {:ok, _settings} ->
        SymphonyElixir.Linear.Adapter

      {:error, reason} ->
        raise ArgumentError, "Unable to select tracker adapter: #{inspect(reason)}"
    end
  end
end
