defmodule SymphonyElixir.Redaction do
  @moduledoc """
  Removes dispatcher credential values from log, error, and dashboard payloads.

  Hard-isolation configuration only permits these dedicated parent variables as
  credential sources, so redaction never needs to inspect user credential files.
  """

  @secret_names [
    "LINEAR_API_KEY",
    "SYMPHONY_FASTPATH_GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN"
  ]

  @replacement "[REDACTED]"

  @spec redact(term()) :: term()
  def redact(value), do: redact(value, secret_values())

  @spec redact(term(), [String.t()]) :: term()
  def redact(value, secrets) when is_binary(value) and is_list(secrets) do
    Enum.reduce(secrets, value, fn secret, redacted ->
      String.replace(redacted, secret, @replacement)
    end)
  end

  def redact(value, secrets) when is_map(value) and is_list(secrets) do
    Map.new(value, fn {key, nested} -> {redact(key, secrets), redact(nested, secrets)} end)
  end

  def redact(value, secrets) when is_list(value) and is_list(secrets),
    do: Enum.map(value, &redact(&1, secrets))

  def redact(value, secrets) when is_tuple(value) and is_list(secrets) do
    value |> Tuple.to_list() |> Enum.map(&redact(&1, secrets)) |> List.to_tuple()
  end

  def redact(value, _secrets), do: value

  @spec secret_values() :: [String.t()]
  def secret_values do
    @secret_names
    |> Enum.map(&System.get_env/1)
    |> Enum.filter(&(is_binary(&1) and &1 != ""))
    |> Enum.uniq()
    |> Enum.sort_by(&byte_size/1, :desc)
  end
end
