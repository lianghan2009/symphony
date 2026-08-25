defmodule SymphonyElixir.PathSafety do
  @moduledoc false

  @spec canonicalize(Path.t()) :: {:ok, Path.t()} | {:error, term()}
  def canonicalize(path) when is_binary(path) do
    expanded_path = Path.expand(path)
    {root, segments} = split_absolute_path(expanded_path)

    case resolve_segments(root, [], segments) do
      {:ok, canonical_path} ->
        {:ok, canonical_path}

      {:error, reason} ->
        {:error, {:path_canonicalize_failed, expanded_path, reason}}
    end
  end

  @doc """
  Canonicalizes a hard-isolation path while rejecting every symlink/reparse-point
  component instead of following it.
  """
  @spec canonicalize_no_links(Path.t(), keyword()) :: {:ok, Path.t()} | {:error, term()}
  def canonicalize_no_links(path, opts \\ []) when is_binary(path) do
    expanded_path = Path.expand(path)
    {root, segments} = split_absolute_path(expanded_path)
    allow_missing_leaf = Keyword.get(opts, :allow_missing_leaf, false)

    case reject_link_segments(root, [], segments, allow_missing_leaf) do
      {:ok, canonical_path} ->
        {:ok, canonical_path}

      {:error, reason} ->
        {:error, {:path_canonicalize_failed, expanded_path, reason}}
    end
  end

  @doc """
  Returns an OS-backed identity for an existing link-free path.

  Windows uses the volume GUID and NTFS file ID, which lets callers revalidate the
  same directory immediately before deletion. Other platforms use device/inode.
  """
  @spec identity(Path.t()) :: {:ok, map()} | {:error, term()}
  def identity(path) when is_binary(path) do
    with {:ok, canonical_path} <- canonicalize_no_links(path) do
      case :os.type() do
        {:win32, _} -> windows_identity(canonical_path)
        _ -> unix_identity(canonical_path)
      end
    end
  end

  defp split_absolute_path(path) when is_binary(path) do
    [root | segments] = Path.split(path)
    {root, segments}
  end

  defp resolve_segments(root, resolved_segments, []), do: {:ok, join_path(root, resolved_segments)}

  defp resolve_segments(root, resolved_segments, [segment | rest]) do
    candidate_path = join_path(root, resolved_segments ++ [segment])

    case File.lstat(candidate_path) do
      {:ok, %File.Stat{type: :symlink}} ->
        with {:ok, target} <- :file.read_link_all(String.to_charlist(candidate_path)) do
          resolved_target = Path.expand(IO.chardata_to_string(target), join_path(root, resolved_segments))
          {target_root, target_segments} = split_absolute_path(resolved_target)
          resolve_segments(target_root, [], target_segments ++ rest)
        end

      {:ok, _stat} ->
        resolve_segments(root, resolved_segments ++ [segment], rest)

      {:error, :enoent} ->
        {:ok, join_path(root, resolved_segments ++ [segment | rest])}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp reject_link_segments(root, resolved_segments, [], _allow_missing_leaf),
    do: {:ok, join_path(root, resolved_segments)}

  defp reject_link_segments(root, resolved_segments, [segment | rest], allow_missing_leaf) do
    candidate_path = join_path(root, resolved_segments ++ [segment])

    case File.lstat(candidate_path) do
      {:ok, %File.Stat{type: :symlink}} ->
        {:error, {:reparse_point_forbidden, candidate_path}}

      {:ok, _stat} ->
        reject_link_segments(root, resolved_segments ++ [segment], rest, allow_missing_leaf)

      {:error, :enoent} when allow_missing_leaf and rest == [] ->
        {:ok, candidate_path}

      {:error, :enoent} ->
        {:error, {:missing_path_component, candidate_path}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp windows_identity(canonical_path) do
    with {:ok, fsutil} <- find_executable("fsutil.exe"),
         {:ok, mountvol} <- find_executable("mountvol.exe"),
         {file_id_output, 0} <-
           System.cmd(fsutil, ["file", "queryfileid", canonical_path],
             env: scrubbed_windows_env(),
             stderr_to_stdout: true
           ),
         {:ok, file_id} <- parse_file_id(file_id_output),
         [volume_root | _] <- Path.split(canonical_path),
         drive <- String.trim_trailing(volume_root, "/"),
         {volume_output, 0} <-
           System.cmd(mountvol, [drive, "/L"],
             env: scrubbed_windows_env(),
             stderr_to_stdout: true
           ),
         {:ok, volume_guid} <- parse_volume_guid(volume_output) do
      {:ok,
       %{
         platform: "windows",
         canonical_path: canonical_path,
         volume_guid: volume_guid,
         file_id: file_id
       }}
    else
      {_output, status} when is_integer(status) -> {:error, {:windows_path_identity_failed, status}}
      {:error, reason} -> {:error, reason}
      _ -> {:error, :windows_path_identity_failed}
    end
  end

  defp unix_identity(canonical_path) do
    case File.stat(canonical_path) do
      {:ok, stat} ->
        {:ok,
         %{
           platform: "unix",
           canonical_path: canonical_path,
           device: {stat.major_device, stat.minor_device},
           inode: stat.inode
         }}

      {:error, reason} ->
        {:error, {:path_identity_failed, canonical_path, reason}}
    end
  end

  defp find_executable(name) do
    case System.find_executable(name) do
      nil -> {:error, {:required_executable_not_found, name}}
      path -> {:ok, path}
    end
  end

  defp parse_file_id(output) do
    case Regex.run(~r/0x[0-9a-f]+/i, IO.iodata_to_binary(output)) do
      [value] -> {:ok, String.downcase(value)}
      _ -> {:error, :invalid_windows_file_id}
    end
  end

  defp parse_volume_guid(output) do
    case Regex.run(~r/\\\\\?\\Volume\{[0-9a-f-]+\}\\/i, IO.iodata_to_binary(output)) do
      [value] -> {:ok, String.downcase(value)}
      _ -> {:error, :invalid_windows_volume_guid}
    end
  end

  defp scrubbed_windows_env do
    unset = Enum.map(System.get_env(), fn {key, _value} -> {key, nil} end)

    bootstrap =
      ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"]
      |> Enum.flat_map(fn key ->
        case System.get_env(key) do
          value when is_binary(value) and value != "" -> [{key, value}]
          _ -> []
        end
      end)

    unset ++ bootstrap
  end

  defp join_path(root, segments) when is_list(segments) do
    Enum.reduce(segments, root, fn segment, acc -> Path.join(acc, segment) end)
  end
end
