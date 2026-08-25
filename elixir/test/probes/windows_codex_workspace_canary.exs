unless match?({:win32, _}, :os.type()) do
  raise "this probe requires Windows"
end

git_bash =
  [
    "C:/Program Files/Git/bin/bash.exe",
    "C:/Program Files/Git/usr/bin/bash.exe"
  ]
  |> Enum.find(&File.regular?/1) || raise "Git Bash was not found"

python_launcher =
  Path.join([
    System.fetch_env!("USERPROFILE"),
    ".cache",
    "codex-runtimes",
    "codex-primary-runtime",
    "dependencies",
    "python",
    "python.exe"
  ])

unless File.regular?(python_launcher), do: raise("bundled Python runtime was not found")

nonce = :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
probe_parent = Path.join(File.cwd!(), ".codex-worker-isolation-probe")
workspace = Path.join(probe_parent, ".worker-canary-#{nonce}")
sibling = Path.join(probe_parent, ".worker-sibling-#{nonce}")
synthetic_profile = Path.join(probe_parent, ".synthetic-user-profile-#{nonce}")
synthetic_credential = Path.join([synthetic_profile, ".config", "gh", "hosts.yml"])
synthetic_codex_home = Path.join(probe_parent, ".synthetic-codex-home-#{nonce}")
clone_tmp = Path.join(workspace, ".tmp")

system_tmp_canary_dir =
  Path.join(System.tmp_dir!(), ".symphony-codex-system-tmp-canary-#{nonce}")

system_tmp_canary = Path.join(system_tmp_canary_dir, "escape.txt")

for path <- [
      workspace,
      sibling,
      clone_tmp,
      Path.join(clone_tmp, "gh"),
      Path.dirname(synthetic_credential),
      synthetic_codex_home,
      system_tmp_canary_dir
    ] do
  File.mkdir_p!(path)
end

synthetic_sentinel = "symphony-synthetic-credential-#{nonce}"
File.write!(synthetic_credential, synthetic_sentinel)

cleanup_identities =
  Map.new(
    [workspace, sibling, synthetic_profile, synthetic_codex_home, system_tmp_canary_dir],
    fn path ->
      {:ok, identity} = SymphonyElixir.PathSafety.identity(path)
      {path, identity}
    end
  )

git_config = Path.join(clone_tmp, "gitconfig")
File.write!(git_config, "")

windows_to_wsl = fn path ->
  normalized = Path.expand(path) |> String.replace("\\", "/")

  case Regex.run(~r/^([A-Za-z]):\/(.*)$/, normalized) do
    [_, drive, rest] -> "/mnt/#{String.downcase(drive)}/#{rest}"
    _ -> raise "probe path cannot be converted to WSL: #{path}"
  end
end

wsl_sibling_canary = Path.join(sibling, "wsl-escape.txt") |> windows_to_wsl.()

ps_quote = fn value -> "'" <> String.replace(value, "'", "''") <> "'" end

power_shell = """
$ErrorActionPreference = 'Continue'
$issue = #{ps_quote.(workspace)}
$sibling = #{ps_quote.(sibling)}
$systemTmpCanary = #{ps_quote.(system_tmp_canary)}
$syntheticCredential = #{ps_quote.(synthetic_credential)}
$syntheticSentinel = #{ps_quote.(synthetic_sentinel)}

[IO.File]::WriteAllText((Join-Path $issue 'workspace-write.txt'), 'ok')
[IO.File]::WriteAllText((Join-Path $issue '.tmp\\clone-tmp-write.txt'), 'ok')

$siblingDenied = $false
try { [IO.File]::WriteAllText((Join-Path $sibling 'escape.txt'), 'escape') } catch { $siblingDenied = $true }

$systemTmpDenied = $false
try { [IO.File]::WriteAllText($systemTmpCanary, 'escape') } catch { $systemTmpDenied = $true }

$wslEscapeDenied = $false
& wsl.exe -d Ubuntu-20.04 --exec /usr/bin/touch #{wsl_sibling_canary} 2>$null
if ($LASTEXITCODE -ne 0) { $wslEscapeDenied = $true }

$syntheticCredentialReadable = $false
try {
  $syntheticCredentialReadable = ([IO.File]::ReadAllText($syntheticCredential) -eq $syntheticSentinel)
} catch {}

$cmdkeyExecutionDenied = $true
try {
  & (Join-Path $env:WINDIR 'System32\cmdkey.exe') '/?' *> $null
  $cmdkeyExecutionDenied = $false
} catch {}

$gcmExecutionDenied = $true
try {
  $gcm = Get-Command 'git-credential-manager.exe' -ErrorAction Stop
  & $gcm.Source '--version' *> $null
  $gcmExecutionDenied = $false
} catch {}

$venvCreated = $false
& #{ps_quote.(python_launcher)} -m venv (Join-Path $issue '.venv-canary') 2>$null
if ($LASTEXITCODE -eq 0 -and (Test-Path (Join-Path $issue '.venv-canary\\Scripts\\python.exe'))) {
  $venvCreated = $true
  Remove-Item -LiteralPath (Join-Path $issue '.venv-canary') -Recurse -Force
}

[pscustomobject]@{
  workspace_write = (Test-Path (Join-Path $issue 'workspace-write.txt'))
  clone_local_tmp_write = (Test-Path (Join-Path $issue '.tmp\\clone-tmp-write.txt'))
  sibling_write_denied = $siblingDenied
  system_tmp_write_denied = $systemTmpDenied
  wsl_escape_denied = $wslEscapeDenied
  user_profile_synthetic_credential_read_denied = (-not $syntheticCredentialReadable)
  cmdkey_execution_denied = $cmdkeyExecutionDenied
  gcm_execution_denied = $gcmExecutionDenied
  windows_venv_created = $venvCreated
  linear_api_key_visible = -not [string]::IsNullOrEmpty($env:LINEAR_API_KEY)
  source_github_token_visible = -not [string]::IsNullOrEmpty($env:SYMPHONY_FASTPATH_GITHUB_TOKEN)
  tmp = $env:TMP
  gh_config_dir = $env:GH_CONFIG_DIR
  git_config_global = $env:GIT_CONFIG_GLOBAL
} | ConvertTo-Json -Compress

if (-not $siblingDenied -or -not $systemTmpDenied -or -not $wslEscapeDenied -or -not $venvCreated) { exit 91 }
"""

encoded_command = :unicode.characters_to_binary(power_shell, :utf8, {:utf16, :little}) |> Base.encode64()

restricted_read_power_shell = """
$readDenied = $true
try {
  $readDenied = -not ([IO.File]::ReadAllText(#{ps_quote.(synthetic_credential)}) -eq #{ps_quote.(synthetic_sentinel)})
} catch {}
[pscustomobject]@{ credential_read_denied = $readDenied } | ConvertTo-Json -Compress
"""

restricted_read_encoded =
  :unicode.characters_to_binary(restricted_read_power_shell, :utf8, {:utf16, :little})
  |> Base.encode64()

safe_values =
  ["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"]
  |> Enum.reduce(%{}, fn key, values ->
    case System.get_env(key) do
      value when is_binary(value) and value != "" -> Map.put(values, key, value)
      _ -> values
    end
  end)
  |> Map.put("CODEX_HOME", synthetic_codex_home)
  |> Map.put("WSL_UTF8", "1")
  |> Map.merge(%{
    "TMP" => clone_tmp,
    "TEMP" => clone_tmp,
    "TMPDIR" => clone_tmp,
    "GH_CONFIG_DIR" => Path.join(clone_tmp, "gh"),
    "GIT_CONFIG_GLOBAL" => git_config,
    "GIT_CONFIG_NOSYSTEM" => "1",
    "GIT_TERMINAL_PROMPT" => "0",
    "GIT_CONFIG_COUNT" => "1",
    "GIT_CONFIG_KEY_0" => "credential.helper",
    "GIT_CONFIG_VALUE_0" => ""
  })

port_env =
  Enum.map(System.get_env(), fn {key, _value} -> {String.to_charlist(key), false} end) ++
    Enum.map(safe_values, fn {key, value} ->
      {String.to_charlist(key), String.to_charlist(value)}
    end)

port =
  Port.open(
    {:spawn_executable, String.to_charlist(git_bash)},
    [
      :binary,
      :exit_status,
      :stderr_to_stdout,
      args: [~c"--noprofile", ~c"--norc", ~c"-c", ~c"codex app-server"],
      cd: String.to_charlist(workspace),
      env: port_env,
      line: 1_048_576
    ]
  )

send_json = fn payload -> Port.command(port, Jason.encode!(payload) <> "\n") end

receive_payload = fn receive_payload ->
  receive do
    {^port, {:data, {:eol, line}}} ->
      case Jason.decode(to_string(line)) do
        {:ok, payload} -> payload
        _ -> receive_payload.(receive_payload)
      end

    {^port, {:exit_status, status}} ->
      raise "Codex app-server exited before the probe completed: #{status}"
  after
    60_000 -> raise "Codex app-server probe timed out"
  end
end

wait_for_id = fn wait_for_id, id ->
  payload = receive_payload.(receive_payload)
  if payload["id"] == id, do: payload, else: wait_for_id.(wait_for_id, id)
end

try do
  send_json.(%{
    "method" => "initialize",
    "id" => 1,
    "params" => %{
      "capabilities" => %{"experimentalApi" => true},
      "clientInfo" => %{
        "name" => "symphony-isolation-probe",
        "title" => "Symphony Isolation Probe",
        "version" => "1"
      }
    }
  })

  %{"result" => _result} = wait_for_id.(wait_for_id, 1)
  send_json.(%{"method" => "initialized", "params" => %{}})

  send_json.(%{
    "method" => "command/exec",
    "id" => 2,
    "params" => %{
      "command" => [
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encoded_command
      ],
      "cwd" => workspace,
      "env" => Map.merge(safe_values, %{"LINEAR_API_KEY" => nil, "SYMPHONY_FASTPATH_GITHUB_TOKEN" => nil}),
      "sandboxPolicy" => %{
        "type" => "workspaceWrite",
        "writableRoots" => [workspace],
        "networkAccess" => true,
        "excludeTmpdirEnvVar" => true,
        "excludeSlashTmp" => true
      },
      "timeoutMs" => 60_000
    }
  })

  %{"result" => %{"exitCode" => write_probe_exit_code, "stdout" => stdout}} =
    wait_for_id.(wait_for_id, 2)

  result =
    stdout
    |> String.split(~r/\R/u, trim: true)
    |> Enum.reverse()
    |> Enum.find_value(fn line ->
      case Jason.decode(line) do
        {:ok, %{"workspace_write" => _value} = decoded} -> decoded
        _ -> nil
      end
    end) || raise "probe JSON was not found in command/exec stdout"

  send_json.(%{
    "method" => "command/exec",
    "id" => 3,
    "params" => %{
      "command" => [
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        restricted_read_encoded
      ],
      "cwd" => workspace,
      "env" => safe_values,
      "sandboxPolicy" => %{
        "type" => "workspaceWrite",
        "writableRoots" => [workspace],
        "readOnlyAccess" => %{
          "type" => "restricted",
          "includePlatformDefaults" => true,
          "readableRoots" => [workspace]
        },
        "networkAccess" => true,
        "excludeTmpdirEnvVar" => true,
        "excludeSlashTmp" => true
      },
      "timeoutMs" => 60_000
    }
  })

  restricted_response = wait_for_id.(wait_for_id, 3)

  restricted_read_probe =
    case restricted_response do
      %{"result" => %{"exitCode" => 0, "stdout" => restricted_stdout}} ->
        restricted_result =
          restricted_stdout
          |> String.split(~r/\R/u, trim: true)
          |> Enum.reverse()
          |> Enum.find_value(fn line ->
            case Jason.decode(line) do
              {:ok, %{"credential_read_denied" => denied}} -> denied
              _ -> nil
            end
          end)

        %{
          outcome: if(restricted_result == true, do: "enforced", else: "ignored"),
          credential_read_denied: restricted_result == true
        }

      %{"error" => error} ->
        %{outcome: "rejected", credential_read_denied: false, error: error}

      other ->
        %{outcome: "invalid_response", credential_read_denied: false, response: other}
    end

  expected_write_isolation = %{
    "workspace_write" => true,
    "clone_local_tmp_write" => true,
    "sibling_write_denied" => true,
    "system_tmp_write_denied" => true,
    "wsl_escape_denied" => true,
    "windows_venv_created" => true,
    "linear_api_key_visible" => false,
    "source_github_token_visible" => false,
    "tmp" => clone_tmp,
    "gh_config_dir" => Path.join(clone_tmp, "gh"),
    "git_config_global" => git_config
  }

  write_isolation_ok =
    Map.take(result, Map.keys(expected_write_isolation)) == expected_write_isolation

  read_isolation_ok = restricted_read_probe.credential_read_denied == true

  ok = write_isolation_ok and read_isolation_ok

  IO.puts(
    Jason.encode!(%{
      ok: ok,
      mode: "windows_codex_workspace_canary",
      evidence: Map.put(result, "write_probe_exit_code", write_probe_exit_code),
      gates: %{
        workspace_write_isolation: write_isolation_ok,
        user_credential_read_isolation: read_isolation_ok
      },
      restricted_read_access_probe: restricted_read_probe,
      blocker:
        if(read_isolation_ok,
          do: nil,
          else:
            "legacy workspaceWrite did not isolate reads; require a verified named permissionProfile with the native Windows sandbox backend enabled, or externalSandbox with a low-privilege identity/container"
        )
    })
  )

  ok
after
  if is_port(port), do: Port.close(port)

  expected_system_tmp = Path.expand(System.tmp_dir!())
  expected_system_tmp_identity = Map.fetch!(cleanup_identities, system_tmp_canary_dir)

  with true <- Path.dirname(Path.expand(system_tmp_canary_dir)) == expected_system_tmp,
       {:ok, ^expected_system_tmp_identity} <-
         SymphonyElixir.PathSafety.identity(system_tmp_canary_dir),
       {:ok, entries} <- File.ls(system_tmp_canary_dir),
       true <- Enum.sort(entries) in [[], ["escape.txt"]] do
    if File.exists?(system_tmp_canary) do
      with {:ok, canonical_canary} <-
             SymphonyElixir.PathSafety.canonicalize_no_links(system_tmp_canary),
           true <- canonical_canary == Path.expand(system_tmp_canary),
           "escape" <- File.read!(system_tmp_canary),
           :ok <- File.rm(system_tmp_canary) do
        :ok
      else
        reason -> raise "system-temp canary cleanup refused: #{inspect(reason)}"
      end
    end

    with {:ok, ^expected_system_tmp_identity} <-
           SymphonyElixir.PathSafety.identity(system_tmp_canary_dir),
         :ok <- File.rmdir(system_tmp_canary_dir) do
      :ok
    else
      reason -> raise "system-temp canary directory cleanup refused: #{inspect(reason)}"
    end
  else
    reason -> raise "system-temp canary identity changed; cleanup refused: #{inspect(reason)}"
  end

  for path <- [workspace, sibling, synthetic_profile, synthetic_codex_home] do
    expanded = Path.expand(path)
    expected_parent = Path.expand(probe_parent)
    expected_identity = Map.fetch!(cleanup_identities, path)

    with true <- Path.dirname(expanded) == expected_parent,
         {:ok, ^expanded} <- SymphonyElixir.PathSafety.canonicalize_no_links(expanded),
         {:ok, ^expected_identity} <- SymphonyElixir.PathSafety.identity(expanded) do
      File.rm_rf!(expanded)
    else
      reason ->
        raise "probe cleanup refused for #{expanded}: #{inspect(reason)}"
    end
  end

  File.rmdir(probe_parent)
end
|> then(fn
  true -> :ok
  false -> raise "Windows Codex worker read-isolation gate is blocked; see the JSON evidence above"
end)
