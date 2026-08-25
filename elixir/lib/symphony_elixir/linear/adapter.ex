defmodule SymphonyElixir.Linear.Adapter do
  @moduledoc """
  Linear-backed tracker adapter.
  """

  @behaviour SymphonyElixir.Tracker

  alias SymphonyElixir.{Config, HardIsolation, Linear.Client}

  @create_comment_mutation """
  mutation SymphonyCreateComment($issueId: String!, $body: String!) {
    commentCreate(input: {issueId: $issueId, body: $body}) {
      success
    }
  }
  """

  @update_state_mutation """
  mutation SymphonyUpdateIssueState($issueId: String!, $stateId: String!) {
    issueUpdate(id: $issueId, input: {stateId: $stateId}) {
      success
    }
  }
  """

  @state_lookup_query """
  query SymphonyResolveStateId($issueId: String!, $stateName: String!) {
    issue(id: $issueId) {
      team {
        states(filter: {name: {eq: $stateName}}, first: 1) {
          nodes {
            id
          }
        }
      }
    }
  }
  """

  @spec fetch_candidate_issues() :: {:ok, [term()]} | {:error, term()}
  def fetch_candidate_issues do
    with :ok <- Config.runtime_admission() do
      client_module().fetch_candidate_issues()
    end
  end

  @spec fetch_issues_by_states([String.t()]) :: {:ok, [term()]} | {:error, term()}
  def fetch_issues_by_states(states) do
    with :ok <- Config.runtime_admission() do
      client_module().fetch_issues_by_states(states)
    end
  end

  @spec fetch_issue_states_by_ids([String.t()]) :: {:ok, [term()]} | {:error, term()}
  def fetch_issue_states_by_ids(issue_ids) do
    with :ok <- Config.runtime_admission() do
      client_module().fetch_issue_states_by_ids(issue_ids)
    end
  end

  @spec create_comment(String.t() | map(), String.t()) :: :ok | {:error, term()}
  def create_comment(issue_or_id, body) when is_binary(body) do
    with {:ok, issue_id} <- authorize_mutation_target(issue_or_id),
         {:ok, response} <- client_module().graphql(@create_comment_mutation, %{issueId: issue_id, body: body}),
         true <- get_in(response, ["data", "commentCreate", "success"]) == true do
      :ok
    else
      false -> {:error, :comment_create_failed}
      {:error, reason} -> {:error, reason}
      _ -> {:error, :comment_create_failed}
    end
  end

  @spec update_issue_state(String.t() | map(), String.t()) :: :ok | {:error, term()}
  def update_issue_state(issue_or_id, state_name) when is_binary(state_name) do
    with {:ok, issue_id} <- authorize_mutation_target(issue_or_id),
         {:ok, state_id} <- resolve_state_id(issue_id, state_name),
         {:ok, response} <-
           client_module().graphql(@update_state_mutation, %{issueId: issue_id, stateId: state_id}),
         true <- get_in(response, ["data", "issueUpdate", "success"]) == true do
      :ok
    else
      false -> {:error, :issue_update_failed}
      {:error, reason} -> {:error, reason}
      _ -> {:error, :issue_update_failed}
    end
  end

  defp client_module do
    Application.get_env(:symphony_elixir, :linear_client_module, Client)
  end

  defp authorize_mutation_target(issue_or_id) do
    with :ok <- Config.runtime_admission(),
         settings <- Config.settings!(),
         {:ok, issue_id} <- HardIsolation.authorize_tracker_mutation(settings, issue_or_id) do
      if HardIsolation.enabled?(settings) do
        authorize_fresh_hard_isolation_target(settings, issue_id)
      else
        {:ok, issue_id}
      end
    end
  end

  defp authorize_fresh_hard_isolation_target(settings, issue_id) do
    with {:ok, issues} <- client_module().fetch_issue_states_by_ids([issue_id]),
         fresh_issue when not is_nil(fresh_issue) <-
           Enum.find(issues, &(Map.get(&1, :id) == issue_id)),
         {:ok, ^issue_id} <- HardIsolation.authorize_tracker_mutation(settings, fresh_issue) do
      {:ok, issue_id}
    else
      nil -> {:error, {:tracker_mutation_issue_not_found, issue_id}}
      {:error, reason} -> {:error, reason}
      _ -> {:error, {:tracker_mutation_scope_refresh_failed, issue_id}}
    end
  end

  defp resolve_state_id(issue_id, state_name) do
    with {:ok, response} <-
           client_module().graphql(@state_lookup_query, %{issueId: issue_id, stateName: state_name}),
         state_id when is_binary(state_id) <-
           get_in(response, ["data", "issue", "team", "states", "nodes", Access.at(0), "id"]) do
      {:ok, state_id}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :state_not_found}
    end
  end
end
