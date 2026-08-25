defmodule SymphonyElixir.Codex.DynamicTool do
  @moduledoc """
  Executes client-side tool calls requested by Codex app-server turns.
  """

  alias SymphonyElixir.{Config, Linear.Client, Tracker}

  @linear_graphql_tool "linear_graphql"
  @linear_create_comment_tool "linear_create_comment"
  @linear_update_issue_state_tool "linear_update_issue_state"
  @linear_graphql_description """
  Execute a raw GraphQL query or mutation against Linear using Symphony's configured auth.
  """
  @linear_graphql_input_schema %{
    "type" => "object",
    "additionalProperties" => false,
    "required" => ["query"],
    "properties" => %{
      "query" => %{
        "type" => "string",
        "description" => "GraphQL query or mutation document to execute against Linear."
      },
      "variables" => %{
        "type" => ["object", "null"],
        "description" => "Optional GraphQL variables object.",
        "additionalProperties" => true
      }
    }
  }
  @linear_create_comment_input_schema %{
    "type" => "object",
    "additionalProperties" => false,
    "required" => ["body"],
    "properties" => %{
      "body" => %{"type" => "string", "minLength" => 1}
    }
  }
  @linear_update_issue_state_input_schema %{
    "type" => "object",
    "additionalProperties" => false,
    "required" => ["state_name"],
    "properties" => %{
      "state_name" => %{"type" => "string", "minLength" => 1}
    }
  }

  @spec execute(String.t() | nil, term(), keyword()) :: map()
  def execute(tool, arguments, opts \\ []) do
    case Config.runtime_admission() do
      :ok -> do_execute(tool, arguments, opts)
      {:error, reason} -> failure_response(tool_error_payload({:runtime_admission_refused, reason}))
    end
  end

  defp do_execute(tool, arguments, opts) do
    case tool do
      @linear_graphql_tool ->
        if scoped_mutations?() do
          failure_response(tool_error_payload(:raw_linear_graphql_disabled))
        else
          execute_linear_graphql(arguments, opts)
        end

      @linear_create_comment_tool ->
        execute_scoped_mutation(:comment, arguments, opts)

      @linear_update_issue_state_tool ->
        execute_scoped_mutation(:state, arguments, opts)

      other ->
        failure_response(%{
          "error" => %{
            "message" => "Unsupported dynamic tool: #{inspect(other)}.",
            "supportedTools" => supported_tool_names()
          }
        })
    end
  end

  @spec tool_specs(map() | nil) :: [map()]
  def tool_specs(issue \\ nil) do
    case Config.runtime_admission() do
      :ok ->
        if scoped_mutations?() do
          scoped_tool_specs(issue)
        else
          [
            %{
              "name" => @linear_graphql_tool,
              "description" => @linear_graphql_description,
              "inputSchema" => @linear_graphql_input_schema
            }
          ]
        end

      {:error, _reason} ->
        []
    end
  end

  defp scoped_tool_specs(issue) do
    if issue_in_mutation_scope?(issue) do
      [
        %{
          "name" => @linear_create_comment_tool,
          "description" => "Create a comment on the current, project-scoped Linear issue.",
          "inputSchema" => @linear_create_comment_input_schema
        },
        %{
          "name" => @linear_update_issue_state_tool,
          "description" => "Update the state of the current, project-scoped Linear issue.",
          "inputSchema" => @linear_update_issue_state_input_schema
        }
      ]
    else
      []
    end
  end

  defp execute_scoped_mutation(kind, arguments, opts) do
    issue = Keyword.get(opts, :issue)

    with true <- issue_in_mutation_scope?(issue),
         {:ok, value} <- mutation_argument(kind, arguments),
         :ok <- run_scoped_mutation(kind, issue, value) do
      graphql_response(%{"success" => true})
    else
      false -> failure_response(tool_error_payload(:tracker_mutation_project_scope_required))
      {:error, reason} -> failure_response(tool_error_payload(reason))
    end
  end

  defp mutation_argument(:comment, arguments), do: required_string_argument(arguments, "body")
  defp mutation_argument(:state, arguments), do: required_string_argument(arguments, "state_name")

  defp required_string_argument(arguments, key) when is_map(arguments) do
    case Map.get(arguments, key) || Map.get(arguments, String.to_atom(key)) do
      value when is_binary(value) ->
        case String.trim(value) do
          "" -> {:error, {:invalid_tool_argument, key}}
          trimmed -> {:ok, trimmed}
        end

      _ ->
        {:error, {:invalid_tool_argument, key}}
    end
  end

  defp required_string_argument(_arguments, key), do: {:error, {:invalid_tool_argument, key}}

  defp run_scoped_mutation(:comment, issue, body), do: Tracker.create_comment(issue, body)
  defp run_scoped_mutation(:state, issue, state_name), do: Tracker.update_issue_state(issue, state_name)

  defp scoped_mutations? do
    Config.settings!().tracker.mutation_project_allowlist != []
  end

  defp issue_in_mutation_scope?(%{project_id: project_id, project_slug: project_slug})
       when is_binary(project_id) and is_binary(project_slug) do
    issue_in_configured_scope?(project_id, project_slug)
  end

  defp issue_in_mutation_scope?(%{
         "project_id" => project_id,
         "project_slug" => project_slug
       })
       when is_binary(project_id) and is_binary(project_slug) do
    issue_in_configured_scope?(project_id, project_slug)
  end

  defp issue_in_mutation_scope?(%{project_slug: project_slug}) when is_binary(project_slug) do
    settings = Config.settings!()

    not SymphonyElixir.HardIsolation.enabled?(settings) and
      project_slug in settings.tracker.mutation_project_allowlist
  end

  defp issue_in_mutation_scope?(%{"project_slug" => project_slug}) when is_binary(project_slug) do
    settings = Config.settings!()

    not SymphonyElixir.HardIsolation.enabled?(settings) and
      project_slug in settings.tracker.mutation_project_allowlist
  end

  defp issue_in_mutation_scope?(_issue), do: false

  defp issue_in_configured_scope?(project_id, project_slug) do
    settings = Config.settings!()
    scope = SymphonyElixir.HardIsolation.trusted_scope()

    if SymphonyElixir.HardIsolation.enabled?(settings) do
      project_id == scope.project_id and project_slug == scope.project_slug
    else
      project_slug in settings.tracker.mutation_project_allowlist
    end
  end

  defp execute_linear_graphql(arguments, opts) do
    linear_client = Keyword.get(opts, :linear_client, &Client.graphql/3)

    with {:ok, query, variables} <- normalize_linear_graphql_arguments(arguments),
         {:ok, response} <- linear_client.(query, variables, []) do
      graphql_response(response)
    else
      {:error, reason} ->
        failure_response(tool_error_payload(reason))
    end
  end

  defp normalize_linear_graphql_arguments(arguments) when is_binary(arguments) do
    case String.trim(arguments) do
      "" -> {:error, :missing_query}
      query -> {:ok, query, %{}}
    end
  end

  defp normalize_linear_graphql_arguments(arguments) when is_map(arguments) do
    case normalize_query(arguments) do
      {:ok, query} ->
        case normalize_variables(arguments) do
          {:ok, variables} ->
            {:ok, query, variables}

          {:error, reason} ->
            {:error, reason}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp normalize_linear_graphql_arguments(_arguments), do: {:error, :invalid_arguments}

  defp normalize_query(arguments) do
    case Map.get(arguments, "query") || Map.get(arguments, :query) do
      query when is_binary(query) ->
        case String.trim(query) do
          "" -> {:error, :missing_query}
          trimmed -> {:ok, trimmed}
        end

      _ ->
        {:error, :missing_query}
    end
  end

  defp normalize_variables(arguments) do
    case Map.get(arguments, "variables") || Map.get(arguments, :variables) || %{} do
      variables when is_map(variables) -> {:ok, variables}
      _ -> {:error, :invalid_variables}
    end
  end

  defp graphql_response(response) do
    success =
      case response do
        %{"errors" => errors} when is_list(errors) and errors != [] -> false
        %{errors: errors} when is_list(errors) and errors != [] -> false
        _ -> true
      end

    dynamic_tool_response(success, encode_payload(response))
  end

  defp failure_response(payload) do
    dynamic_tool_response(false, encode_payload(payload))
  end

  defp dynamic_tool_response(success, output) when is_boolean(success) and is_binary(output) do
    %{
      "success" => success,
      "output" => output,
      "contentItems" => [
        %{
          "type" => "inputText",
          "text" => output
        }
      ]
    }
  end

  defp encode_payload(payload) when is_map(payload) or is_list(payload) do
    Jason.encode!(payload, pretty: true)
  end

  defp encode_payload(payload), do: inspect(payload)

  defp tool_error_payload(:missing_query) do
    %{
      "error" => %{
        "message" => "`linear_graphql` requires a non-empty `query` string."
      }
    }
  end

  defp tool_error_payload(:raw_linear_graphql_disabled) do
    %{
      "error" => %{
        "message" => "Raw Linear GraphQL is disabled by the tracker project mutation allowlist."
      }
    }
  end

  defp tool_error_payload(:invalid_arguments) do
    %{
      "error" => %{
        "message" => "`linear_graphql` expects either a GraphQL query string or an object with `query` and optional `variables`."
      }
    }
  end

  defp tool_error_payload(:invalid_variables) do
    %{
      "error" => %{
        "message" => "`linear_graphql.variables` must be a JSON object when provided."
      }
    }
  end

  defp tool_error_payload(:missing_linear_api_token) do
    %{
      "error" => %{
        "message" => "Symphony is missing Linear auth. Set `linear.api_key` in `WORKFLOW.md` or export `LINEAR_API_KEY`."
      }
    }
  end

  defp tool_error_payload({:linear_api_status, status}) do
    %{
      "error" => %{
        "message" => "Linear GraphQL request failed with HTTP #{status}.",
        "status" => status
      }
    }
  end

  defp tool_error_payload({:linear_api_request, reason}) do
    %{
      "error" => %{
        "message" => "Linear GraphQL request failed before receiving a successful response.",
        "reason" => inspect(reason)
      }
    }
  end

  defp tool_error_payload(reason) do
    %{
      "error" => %{
        "message" => "Linear GraphQL tool execution failed.",
        "reason" => inspect(reason)
      }
    }
  end

  defp supported_tool_names do
    Enum.map(tool_specs(), & &1["name"])
  end
end
