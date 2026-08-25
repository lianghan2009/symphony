defmodule SymphonyElixir.CLI do
  @moduledoc """
  Escript entrypoint for running Symphony with an explicit WORKFLOW.md path.
  """

  alias SymphonyElixir.{LogFile, Preflight}

  @acknowledgement_switch :i_understand_that_this_will_be_running_without_the_usual_guardrails
  @switches [
    {@acknowledgement_switch, :boolean},
    logs_root: :string,
    port: :integer,
    preflight_only: :boolean,
    workspace: :string
  ]

  @type ensure_started_result :: {:ok, [atom()]} | {:error, term()}
  @type deps :: %{
          optional(:guardrails_ack_required?) => (String.t() -> boolean()),
          optional(:validate_runtime) => (-> :ok | {:error, term()}),
          file_regular?: (String.t() -> boolean()),
          set_workflow_file_path: (String.t() -> :ok | {:error, term()}),
          set_logs_root: (String.t() -> :ok | {:error, term()}),
          set_server_port_override: (non_neg_integer() | nil -> :ok | {:error, term()}),
          ensure_all_started: (-> ensure_started_result()),
          preflight: (String.t(), String.t() -> {:ok, map()} | {:error, term()})
        }

  @spec main([String.t()]) :: no_return()
  def main(args) do
    case evaluate(args) do
      :ok ->
        wait_for_shutdown()

      {:preflight, report} ->
        IO.puts(Jason.encode!(report))
        System.halt(0)

      {:error, message} ->
        IO.puts(:stderr, message)
        System.halt(1)
    end
  end

  @spec evaluate([String.t()], deps()) :: :ok | {:preflight, map()} | {:error, String.t()}
  def evaluate(args, deps \\ runtime_deps()) do
    case OptionParser.parse(args, strict: @switches) do
      {opts, positional, []} when length(positional) <= 1 ->
        workflow_path = List.first(positional) || Path.expand("WORKFLOW.md")

        if Keyword.get(opts, :preflight_only, false) do
          run_preflight(workflow_path, opts, deps)
        else
          with :ok <- reject_preflight_workspace_option(opts),
               :ok <- require_guardrails_acknowledgement(opts, workflow_path, deps),
               :ok <- maybe_set_logs_root(opts, deps),
               :ok <- maybe_set_server_port(opts, deps) do
            run(workflow_path, deps)
          end
        end

      _ ->
        {:error, usage_message()}
    end
  end

  @spec run(String.t(), deps()) :: :ok | {:error, String.t()}
  def run(workflow_path, deps) do
    expanded_path = Path.expand(workflow_path)

    if deps.file_regular?.(expanded_path) do
      :ok = deps.set_workflow_file_path.(expanded_path)

      case Map.get(deps, :validate_runtime, fn -> :ok end).() do
        :ok ->
          case deps.ensure_all_started.() do
            {:ok, _started_apps} ->
              :ok

            {:error, reason} ->
              {:error, "Failed to start Symphony with workflow #{expanded_path}: #{inspect(reason)}"}
          end

        {:error, reason} ->
          {:error, "Runtime admission refused for workflow #{expanded_path}: #{inspect(reason)}"}
      end
    else
      {:error, "Workflow file not found: #{expanded_path}"}
    end
  end

  @spec usage_message() :: String.t()
  defp usage_message do
    "Usage: symphony [--logs-root <path>] [--port <port>] [path-to-WORKFLOW.md] | " <>
      "symphony --preflight-only --workspace <disposable-issue-path> [path-to-WORKFLOW.md]"
  end

  @spec runtime_deps() :: deps()
  defp runtime_deps do
    %{
      file_regular?: &File.regular?/1,
      set_workflow_file_path: &SymphonyElixir.Workflow.set_workflow_file_path/1,
      set_logs_root: &set_logs_root/1,
      set_server_port_override: &set_server_port_override/1,
      ensure_all_started: fn -> Application.ensure_all_started(:symphony_elixir) end,
      preflight: &Preflight.run/2,
      guardrails_ack_required?: fn path -> not Preflight.hard_isolation_workflow?(path) end,
      validate_runtime: &SymphonyElixir.Config.validate!/0
    }
  end

  defp run_preflight(workflow_path, opts, deps) do
    with :ok <- reject_runtime_options_for_preflight(opts),
         {:ok, workspace} <- preflight_workspace(opts),
         {:ok, report} <- deps.preflight.(Path.expand(workflow_path), Path.expand(workspace)) do
      {:preflight, report}
    else
      {:error, reason} when is_binary(reason) -> {:error, reason}
      {:error, reason} -> {:error, "Preflight failed: #{inspect(reason)}"}
    end
  end

  defp preflight_workspace(opts) do
    case Keyword.get_values(opts, :workspace) do
      [workspace] when is_binary(workspace) ->
        case String.trim(workspace) do
          "" -> {:error, usage_message()}
          value -> {:ok, value}
        end

      _ ->
        {:error, usage_message()}
    end
  end

  defp reject_runtime_options_for_preflight(opts) do
    if Keyword.has_key?(opts, :logs_root) or Keyword.has_key?(opts, :port) or
         Keyword.has_key?(opts, @acknowledgement_switch) do
      {:error, usage_message()}
    else
      :ok
    end
  end

  defp reject_preflight_workspace_option(opts) do
    if Keyword.has_key?(opts, :workspace), do: {:error, usage_message()}, else: :ok
  end

  defp maybe_set_logs_root(opts, deps) do
    case Keyword.get_values(opts, :logs_root) do
      [] ->
        :ok

      values ->
        logs_root = values |> List.last() |> String.trim()

        if logs_root == "" do
          {:error, usage_message()}
        else
          :ok = deps.set_logs_root.(Path.expand(logs_root))
        end
    end
  end

  defp require_guardrails_acknowledgement(opts, workflow_path, deps) do
    ack_required? =
      deps
      |> Map.get(:guardrails_ack_required?, fn _path -> true end)
      |> then(& &1.(Path.expand(workflow_path)))

    if not ack_required? or Keyword.get(opts, @acknowledgement_switch, false) do
      :ok
    else
      {:error, acknowledgement_banner()}
    end
  end

  @spec acknowledgement_banner() :: String.t()
  defp acknowledgement_banner do
    lines = [
      "This Symphony implementation is a low key engineering preview.",
      "Codex will run without any guardrails.",
      "SymphonyElixir is not a supported product and is presented as-is.",
      "To proceed, start with `--i-understand-that-this-will-be-running-without-the-usual-guardrails` CLI argument"
    ]

    width = Enum.max(Enum.map(lines, &String.length/1))
    border = String.duplicate("─", width + 2)
    top = "╭" <> border <> "╮"
    bottom = "╰" <> border <> "╯"
    spacer = "│ " <> String.duplicate(" ", width) <> " │"

    content =
      [
        top,
        spacer
        | Enum.map(lines, fn line ->
            "│ " <> String.pad_trailing(line, width) <> " │"
          end)
      ] ++ [spacer, bottom]

    [
      IO.ANSI.red(),
      IO.ANSI.bright(),
      Enum.join(content, "\n"),
      IO.ANSI.reset()
    ]
    |> IO.iodata_to_binary()
  end

  defp set_logs_root(logs_root) do
    Application.put_env(:symphony_elixir, :log_file, LogFile.default_log_file(logs_root))
    :ok
  end

  defp maybe_set_server_port(opts, deps) do
    case Keyword.get_values(opts, :port) do
      [] ->
        :ok

      values ->
        port = List.last(values)

        if is_integer(port) and port >= 0 do
          :ok = deps.set_server_port_override.(port)
        else
          {:error, usage_message()}
        end
    end
  end

  defp set_server_port_override(port) when is_integer(port) and port >= 0 do
    Application.put_env(:symphony_elixir, :server_port_override, port)
    :ok
  end

  @spec wait_for_shutdown() :: no_return()
  defp wait_for_shutdown do
    case Process.whereis(SymphonyElixir.Supervisor) do
      nil ->
        IO.puts(:stderr, "Symphony supervisor is not running")
        System.halt(1)

      pid ->
        ref = Process.monitor(pid)

        receive do
          {:DOWN, ^ref, :process, ^pid, reason} ->
            case reason do
              :normal -> System.halt(0)
              _ -> System.halt(1)
            end
        end
    end
  end
end
