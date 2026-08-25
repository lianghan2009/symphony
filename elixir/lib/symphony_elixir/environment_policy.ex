defmodule SymphonyElixir.EnvironmentPolicy do
  @moduledoc """
  Builds fail-closed child environments for restricted workers and lifecycle hooks.

  The dispatcher environment is never inherited wholesale. Callers receive both the
  explicitly visible values and an unset list suitable for `System.cmd/3` or `Port.open/2`.
  """

  alias SymphonyElixir.Config.Schema

  @linear_secret_names MapSet.new(["LINEAR_API_KEY", "LINEAR_ASSIGNEE"])
  @forbidden_inherited_names MapSet.new([
                               "GH_TOKEN",
                               "GITHUB_TOKEN",
                               "GITHUB_ENTERPRISE_TOKEN",
                               "GH_ENTERPRISE_TOKEN",
                               "SYMPHONY_FASTPATH_GITHUB_TOKEN",
                               "GIT_ASKPASS",
                               "SSH_ASKPASS",
                               "AWS_ACCESS_KEY_ID",
                               "AWS_SECRET_ACCESS_KEY",
                               "AZURE_CLIENT_SECRET",
                               "GOOGLE_APPLICATION_CREDENTIALS"
                             ])
  @github_child_names MapSet.new(["GH_TOKEN", "GITHUB_TOKEN"])

  @type scope :: :worker | :hook
  @type resolved :: %{
          values: %{String.t() => String.t()},
          system_cmd_env: [{String.t(), String.t() | nil}],
          port_env: [{charlist(), charlist() | false}],
          tmp: Path.t(),
          isolation: map()
        }

  @spec resolve(Schema.t(), scope(), Path.t()) :: {:ok, resolved()} | {:error, term()}
  def resolve(%Schema{} = settings, scope, workspace)
      when scope in [:worker, :hook] and is_binary(workspace) do
    {allowlist, environment_from} = scope_config(settings, scope)

    with :ok <- validate_allowlist(allowlist),
         :ok <- validate_environment_from(environment_from),
         {:ok, inherited} <- inherit_allowlisted(allowlist),
         {:ok, mapped} <- map_parent_environment(environment_from) do
      tmp = Path.join(workspace, ".tmp")
      isolation = isolation_values(tmp)

      values =
        inherited
        |> Map.merge(mapped)
        |> Map.merge(isolation)
        |> scrub_forbidden_dispatcher_secrets(environment_from)

      {:ok,
       %{
         values: values,
         system_cmd_env: system_cmd_env(values),
         port_env: port_env(values),
         tmp: tmp,
         isolation: isolation_metadata(isolation)
       }}
    end
  end

  @doc """
  Resolves the non-secret environment contract used by parser-only preflight.

  The configured `environment_from` mappings are validated, but their source values
  are deliberately never read. Runtime execution continues to use `resolve/3` and
  fails closed when the dedicated source credential is absent.
  """
  @spec resolve_preflight(Schema.t(), scope(), Path.t()) :: {:ok, resolved()} | {:error, term()}
  def resolve_preflight(%Schema{} = settings, scope, workspace)
      when scope in [:worker, :hook] and is_binary(workspace) do
    {allowlist, environment_from} = scope_config(settings, scope)

    with :ok <- validate_allowlist(allowlist),
         :ok <- validate_environment_from(environment_from),
         {:ok, inherited} <- inherit_allowlisted(allowlist) do
      tmp = Path.join(workspace, ".tmp")
      isolation = isolation_values(tmp)

      values =
        inherited
        |> Map.merge(isolation)
        |> scrub_forbidden_dispatcher_secrets(environment_from)

      {:ok,
       %{
         values: values,
         system_cmd_env: system_cmd_env(values),
         port_env: port_env(values),
         tmp: tmp,
         isolation: isolation_metadata(isolation)
       }}
    end
  end

  @spec configured_child_key_names(Schema.t(), scope(), resolved()) :: [String.t()]
  def configured_child_key_names(%Schema{} = settings, scope, %{values: values})
      when scope in [:worker, :hook] do
    {_allowlist, environment_from} = scope_config(settings, scope)

    (Map.keys(values) ++ Map.keys(environment_from))
    |> Enum.map(&String.upcase/1)
    |> Enum.uniq()
    |> Enum.sort()
  end

  @spec prepare_clone_local_files(resolved()) :: :ok | {:error, term()}
  def prepare_clone_local_files(%{tmp: tmp, isolation: isolation}) do
    gh_config_dir = Map.fetch!(isolation, "GH_CONFIG_DIR")
    git_config_global = Map.fetch!(isolation, "GIT_CONFIG_GLOBAL")

    with :ok <- ensure_directory_no_links(tmp),
         :ok <- ensure_directory_no_links(Path.join(tmp, "home")),
         :ok <- ensure_directory_no_links(Path.join(tmp, "xdg")),
         :ok <- ensure_directory_no_links(gh_config_dir),
         :ok <- ensure_empty_file(git_config_global) do
      :ok
    end
  end

  @spec child_key_names(resolved()) :: [String.t()]
  def child_key_names(%{values: values}) when is_map(values) do
    values |> Map.keys() |> Enum.sort()
  end

  @spec linear_api_key_visible?(resolved()) :: boolean()
  def linear_api_key_visible?(%{values: values}) when is_map(values) do
    Enum.any?(@linear_secret_names, &Map.has_key?(values, &1))
  end

  defp scope_config(settings, :worker) do
    {settings.worker.environment_allowlist, settings.worker.environment_from}
  end

  defp scope_config(settings, :hook) do
    {settings.hooks.environment_allowlist, settings.hooks.environment_from}
  end

  defp validate_allowlist(allowlist) when is_list(allowlist) do
    forbidden =
      allowlist
      |> Enum.map(&String.upcase/1)
      |> Enum.filter(&(MapSet.member?(@linear_secret_names, &1) or MapSet.member?(@forbidden_inherited_names, &1)))

    case forbidden do
      [] -> :ok
      names -> {:error, {:unsafe_environment_allowlist, Enum.sort(names)}}
    end
  end

  defp validate_environment_from(environment_from) when is_map(environment_from) do
    invalid =
      Enum.flat_map(environment_from, fn {child, parent} ->
        normalized_child = String.upcase(child)

        cond do
          not valid_env_name?(normalized_child) ->
            [{child, :invalid_child_name}]

          not valid_env_name?(parent) ->
            [{child, :invalid_parent_name}]

          MapSet.member?(@linear_secret_names, normalized_child) ->
            [{child, :linear_secret_forbidden}]

          not MapSet.member?(@github_child_names, normalized_child) ->
            [{child, :unsupported_secret_target}]

          true ->
            []
        end
      end)

    case invalid do
      [] -> :ok
      errors -> {:error, {:unsafe_environment_mapping, errors}}
    end
  end

  defp inherit_allowlisted(allowlist) do
    environment_index =
      System.get_env()
      |> Map.new(fn {key, value} -> {String.upcase(key), value} end)

    inherited =
      Enum.reduce(allowlist, %{}, fn name, acc ->
        normalized = String.upcase(name)

        case Map.get(environment_index, normalized) do
          value when is_binary(value) and value != "" -> Map.put(acc, normalized, value)
          _ -> acc
        end
      end)

    {:ok, inherited}
  end

  defp map_parent_environment(environment_from) do
    environment_index =
      System.get_env()
      |> Map.new(fn {key, value} -> {String.upcase(key), value} end)

    Enum.reduce_while(environment_from, {:ok, %{}}, fn {child, parent}, {:ok, acc} ->
      case Map.get(environment_index, String.upcase(parent)) do
        value when is_binary(value) and value != "" ->
          {:cont, {:ok, Map.put(acc, String.upcase(child), value)}}

        _ ->
          {:halt, {:error, {:missing_mapped_environment, child, parent}}}
      end
    end)
  end

  defp scrub_forbidden_dispatcher_secrets(values, environment_from) do
    mapped_children = environment_from |> Map.keys() |> Enum.map(&String.upcase/1) |> MapSet.new()

    Enum.reduce(@forbidden_inherited_names, values, fn name, acc ->
      if MapSet.member?(mapped_children, name), do: acc, else: Map.delete(acc, name)
    end)
    |> then(fn scrubbed -> Enum.reduce(@linear_secret_names, scrubbed, &Map.delete(&2, &1)) end)
  end

  defp isolation_values(tmp) do
    %{
      "TMP" => tmp,
      "TEMP" => tmp,
      "TMPDIR" => tmp,
      "GH_CONFIG_DIR" => Path.join(tmp, "gh"),
      "GH_PROMPT_DISABLED" => "1",
      "GIT_CONFIG_GLOBAL" => Path.join(tmp, "gitconfig"),
      "GIT_CONFIG_NOSYSTEM" => "1",
      "GIT_TERMINAL_PROMPT" => "0",
      "GCM_INTERACTIVE" => "Never",
      "GIT_CONFIG_COUNT" => "1",
      "GIT_CONFIG_KEY_0" => "credential.helper",
      "GIT_CONFIG_VALUE_0" => ""
    }
  end

  defp isolation_metadata(isolation) do
    %{
      "GH_CONFIG_DIR" => Map.fetch!(isolation, "GH_CONFIG_DIR"),
      "GIT_CONFIG_GLOBAL" => Map.fetch!(isolation, "GIT_CONFIG_GLOBAL"),
      "GIT_CONFIG_NOSYSTEM" => Map.fetch!(isolation, "GIT_CONFIG_NOSYSTEM"),
      "GIT_TERMINAL_PROMPT" => Map.fetch!(isolation, "GIT_TERMINAL_PROMPT"),
      "credential_helpers_disabled" => true
    }
  end

  defp system_cmd_env(values) do
    unset =
      System.get_env()
      |> Map.keys()
      |> Enum.reject(&Map.has_key?(values, String.upcase(&1)))
      |> Enum.map(&{&1, nil})

    set = Enum.map(values, fn {key, value} -> {key, value} end)
    unset ++ set
  end

  defp port_env(values) do
    values
    |> system_cmd_env()
    |> Enum.map(fn
      {key, nil} -> {String.to_charlist(key), false}
      {key, value} -> {String.to_charlist(key), String.to_charlist(value)}
    end)
  end

  defp ensure_empty_file(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :regular, size: 0}} -> :ok
      {:ok, stat} -> {:error, {:unsafe_git_config_global, path, stat.type, stat.size}}
      {:error, :enoent} -> create_empty_file(path)
      {:error, reason} -> {:error, reason}
    end
  end

  defp create_empty_file(path) do
    case File.open(path, [:write, :exclusive]) do
      {:ok, device} -> File.close(device)
      {:error, :eexist} -> ensure_empty_file(path)
      {:error, reason} -> {:error, reason}
    end
  end

  defp ensure_directory_no_links(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :directory}} ->
        :ok

      {:ok, stat} ->
        {:error, {:unsafe_clone_local_directory, path, stat.type}}

      {:error, :enoent} ->
        case File.mkdir(path) do
          :ok -> ensure_directory_no_links(path)
          {:error, :eexist} -> ensure_directory_no_links(path)
          {:error, reason} -> {:error, reason}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp valid_env_name?(value) when is_binary(value),
    do: String.match?(value, ~r/^[A-Za-z_][A-Za-z0-9_]*$/)

  defp valid_env_name?(_value), do: false
end
