defmodule SymphonyElixir.HardIsolationTest do
  use ExUnit.Case, async: false

  alias SymphonyElixir.Config.Schema
  alias SymphonyElixir.{CLI, EnvironmentPolicy, HardIsolation, HookRunner, Preflight}

  @project_slug "cot-knowledge-distillation-fastpath-44639ba3872a"

  setup do
    root =
      Path.join(
        System.tmp_dir!(),
        "symphony-fastpath-isolation-#{System.unique_integer([:positive])}"
      )

    issue = Path.join(root, ".preflight-fastpath-0123456789abcdef0123456789abcdef")
    File.mkdir_p!(issue)

    on_exit(fn -> File.rm_rf(root) end)

    {:ok, root: root, issue: issue}
  end

  test "hard profile merges only the canonical issue root into the resolved sandbox", %{
    root: root,
    issue: issue
  } do
    settings = settings!(root)

    assert {:ok, workspace} = HardIsolation.validate_workspace(settings, issue)
    assert workspace.issue == Path.expand(issue)
    assert workspace.root == Path.expand(root)
    assert workspace.issue_identity.canonical_path == Path.expand(issue)

    assert {:ok,
            %{
              "type" => "workspaceWrite",
              "writableRoots" => [resolved_root],
              "networkAccess" => true,
              "excludeTmpdirEnvVar" => true,
              "excludeSlashTmp" => true
            }} = Schema.resolve_runtime_turn_sandbox_policy(settings, issue)

    assert resolved_root == Path.expand(issue)

    bad_policy = put_in(raw_config(root), ["codex", "turn_sandbox_policy", "writableRoots"], [root])
    assert {:ok, bad_settings} = Schema.parse(bad_policy)

    assert {:error, {:unsafe_turn_sandbox_policy, {:unexpected_keys, ["writableRoots"]}}} =
             Schema.resolve_runtime_turn_sandbox_policy(bad_settings, issue)
  end

  test "hard profile rejects string-cast numeric values", %{root: root} do
    config = put_in(raw_config(root), ["server", "port"], "4200")

    assert {:error, {:invalid_workflow_config, message}} = Schema.parse(config)
    assert message =~ "server.port must be an integer without string coercion"
  end

  test "hard-isolation runtime does not require the legacy danger acknowledgement" do
    caller = self()

    deps = %{
      file_regular?: fn _path -> true end,
      set_workflow_file_path: fn _path -> :ok end,
      set_logs_root: fn _path -> :ok end,
      set_server_port_override: fn _port -> :ok end,
      ensure_all_started: fn ->
        send(caller, :runtime_started)
        {:ok, [:symphony_elixir]}
      end,
      preflight: fn _workflow, _workspace -> {:error, :not_expected} end,
      guardrails_ack_required?: fn _path -> false end
    }

    assert :ok = CLI.evaluate(["WORKFLOW.md"], deps)
    assert_receive :runtime_started
  end

  test "parser-only preflight rejects the legacy danger acknowledgement" do
    caller = self()

    deps = %{
      preflight: fn _workflow, _workspace ->
        send(caller, :unexpected_preflight)
        {:ok, %{}}
      end
    }

    assert {:error, message} =
             CLI.evaluate(
               [
                 "--preflight-only",
                 "--workspace",
                 "disposable-guid-leaf",
                 "--i-understand-that-this-will-be-running-without-the-usual-guardrails",
                 "WORKFLOW.md"
               ],
               deps
             )

    assert message =~ "Usage: symphony"
    refute_receive :unexpected_preflight
  end

  test "hard runtime remains fail-closed until worker credential reads are isolated", %{
    root: root
  } do
    settings = settings!(root)
    assert :ok = HardIsolation.validate_settings(settings, :preflight)

    assert {:error, {:worker_read_isolation_gate_blocked, :external_sandbox_with_low_privilege_identity_or_container_required}} =
             HardIsolation.validate_settings(settings, :runtime)
  end

  test "CLI refuses hard runtime before starting the OTP application" do
    caller = self()

    deps = %{
      file_regular?: fn _path -> true end,
      set_workflow_file_path: fn _path -> :ok end,
      ensure_all_started: fn ->
        send(caller, :unexpected_runtime_start)
        {:ok, [:symphony_elixir]}
      end,
      validate_runtime: fn ->
        {:error, {:worker_read_isolation_gate_blocked, :external_sandbox_with_low_privilege_identity_or_container_required}}
      end
    }

    assert {:error, message} = CLI.run("WORKFLOW.md", deps)
    assert message =~ "Runtime admission refused"
    refute_receive :unexpected_runtime_start
  end

  test "parser-only preflight rejects a process that still contains secrets", %{
    root: root,
    issue: issue
  } do
    previous_token = System.get_env("SYMPHONY_FASTPATH_GITHUB_TOKEN")
    on_exit(fn -> restore_env("SYMPHONY_FASTPATH_GITHUB_TOKEN", previous_token) end)
    System.put_env("SYMPHONY_FASTPATH_GITHUB_TOKEN", "must-be-scrubbed")

    assert {:error, {:preflight_secret_environment_not_scrubbed, visible_names}} = Preflight.run(Path.join(root, "missing-workflow.md"), issue)

    assert "SYMPHONY_FASTPATH_GITHUB_TOKEN" in visible_names
  end

  test "runtime environment maps only the dedicated token and isolates temp and git config", %{
    root: root,
    issue: issue
  } do
    previous_token = System.get_env("SYMPHONY_FASTPATH_GITHUB_TOKEN")
    previous_linear = System.get_env("LINEAR_API_KEY")

    on_exit(fn ->
      restore_env("SYMPHONY_FASTPATH_GITHUB_TOKEN", previous_token)
      restore_env("LINEAR_API_KEY", previous_linear)
    end)

    System.put_env("SYMPHONY_FASTPATH_GITHUB_TOKEN", "dedicated-test-token")
    System.put_env("LINEAR_API_KEY", "must-not-reach-worker")
    settings = settings!(root)

    assert {:ok, environment} = EnvironmentPolicy.resolve(settings, :worker, issue)
    assert environment.values["GH_TOKEN"] == "dedicated-test-token"
    assert environment.values["GITHUB_TOKEN"] == "dedicated-test-token"
    refute Map.has_key?(environment.values, "LINEAR_API_KEY")
    refute Map.has_key?(environment.values, "SYMPHONY_FASTPATH_GITHUB_TOKEN")
    assert environment.values["TMP"] == Path.join(issue, ".tmp")
    assert environment.values["GH_CONFIG_DIR"] == Path.join([issue, ".tmp", "gh"])
    assert environment.values["GIT_CONFIG_GLOBAL"] == Path.join([issue, ".tmp", "gitconfig"])
    assert environment.values["GIT_CONFIG_NOSYSTEM"] == "1"
    assert environment.values["GIT_TERMINAL_PROMPT"] == "0"

    assert :ok = EnvironmentPolicy.prepare_clone_local_files(environment)
    assert File.read!(environment.values["GIT_CONFIG_GLOBAL"]) == ""

    System.delete_env("SYMPHONY_FASTPATH_GITHUB_TOKEN")

    assert {:error, {:missing_mapped_environment, "GH_TOKEN", "SYMPHONY_FASTPATH_GITHUB_TOKEN"}} =
             EnvironmentPolicy.resolve(settings, :worker, issue)
  end

  test "preflight environment validates mappings without loading credential values", %{
    root: root,
    issue: issue
  } do
    previous_token = System.get_env("SYMPHONY_FASTPATH_GITHUB_TOKEN")
    on_exit(fn -> restore_env("SYMPHONY_FASTPATH_GITHUB_TOKEN", previous_token) end)
    System.put_env("SYMPHONY_FASTPATH_GITHUB_TOKEN", "must-not-be-loaded")

    settings = settings!(root)
    assert {:ok, environment} = EnvironmentPolicy.resolve_preflight(settings, :worker, issue)
    refute "GH_TOKEN" in Map.keys(environment.values)
    refute "GITHUB_TOKEN" in Map.keys(environment.values)
    refute "SYMPHONY_FASTPATH_GITHUB_TOKEN" in Map.keys(environment.values)

    assert "GH_TOKEN" in EnvironmentPolicy.configured_child_key_names(settings, :worker, environment)
  end

  test "hard profile rejects any extra inherited environment name", %{root: root} do
    config =
      update_in(raw_config(root), ["worker", "environment_allowlist"], fn allowlist ->
        ["SYMPHONY_FASTPATH_GITHUB_TOKEN" | allowlist]
      end)

    assert {:ok, settings} = Schema.parse(config)

    assert {:error, {:unsafe_environment_allowlist, :worker, details}} =
             HardIsolation.validate_settings(settings, :preflight)

    assert "SYMPHONY_FASTPATH_GITHUB_TOKEN" in details.actual
    refute "SYMPHONY_FASTPATH_GITHUB_TOKEN" in details.expected
  end

  test "tracker mutations require the current issue project", %{root: root} do
    settings = settings!(root)

    assert {:ok, "issue-id"} =
             HardIsolation.authorize_tracker_mutation(settings, %{
               id: "issue-id",
               project_slug: @project_slug
             })

    assert {:error, {:tracker_mutation_project_denied, "other-project", [@project_slug]}} =
             HardIsolation.authorize_tracker_mutation(settings, %{
               id: "issue-id",
               project_slug: "other-project"
             })

    assert {:error, :tracker_mutation_project_scope_required} =
             HardIsolation.authorize_tracker_mutation(settings, "issue-id")
  end

  test "workspace leaf must be a direct GUID child and all reparse components are rejected", %{
    root: root,
    issue: issue
  } do
    settings = settings!(root)

    assert {:error, {:unsafe_workspace_leaf, :guid_required, "KEV-39"}} =
             HardIsolation.validate_workspace(settings, Path.join(root, "KEV-39"), allow_missing_leaf: true)

    assert {:error, {:unsafe_preflight_workspace, :not_direct_issue_child, _, _}} =
             HardIsolation.validate_workspace(settings, Path.join(issue, "nested"), allow_missing_leaf: true)
  end

  test "Windows-visible WSL symlink issue leaves are rejected component-by-component", %{root: root} do
    if windows_wsl_available?() do
      target = Path.join(root, "junction-target")
      junction = Path.join(root, ".preflight-fastpath-fedcba9876543210fedcba9876543210")
      File.mkdir!(target)

      to_wsl = fn path ->
        normalized = Path.expand(path) |> String.replace("\\", "/")
        [_, drive, rest] = Regex.run(~r/^([A-Za-z]):\/(.*)$/, normalized)
        "/mnt/#{String.downcase(drive)}/#{rest}"
      end

      {output, status} =
        System.cmd(
          "wsl.exe",
          ["-d", "Ubuntu-20.04", "--exec", "/bin/ln", "-s", to_wsl.(target), to_wsl.(junction)],
          stderr_to_stdout: true
        )

      assert status == 0, output

      try do
        assert {:error, {:path_canonicalize_failed, _, {:reparse_point_forbidden, _}}} =
                 HardIsolation.validate_workspace(settings!(root), junction)
      after
        File.rm(junction)
      end
    else
      assert true
    end
  end

  test "Windows junction issue leaves are rejected component-by-component" do
    if match?({:win32, _}, :os.type()) do
      case System.get_env("SYMPHONY_PRECREATED_JUNCTION") do
        junction when is_binary(junction) and junction != "" ->
          root = Path.dirname(junction)

          assert {:error, {:path_canonicalize_failed, _, {:reparse_point_forbidden, _}}} =
                   HardIsolation.validate_workspace(settings!(root), junction)

        _ ->
          root =
            Path.join(
              File.cwd!(),
              ".codex-junction-test-#{System.unique_integer([:positive])}-00112233445566778899aabbccddeeff"
            )

          target = Path.join(root, "junction-target")
          junction = Path.join(root, ".preflight-fastpath-00112233445566778899aabbccddeeff")
          File.mkdir_p!(target)

          {output, status} =
            System.cmd(
              System.find_executable("pwsh.exe") || "powershell.exe",
              [
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "New-Item -ItemType Junction -Path $env:SYMPHONY_TEST_JUNCTION -Target $env:SYMPHONY_TEST_TARGET | Out-Null"
              ],
              env: [
                {"SYMPHONY_TEST_JUNCTION", junction},
                {"SYMPHONY_TEST_TARGET", target}
              ],
              stderr_to_stdout: true
            )

          try do
            if status == 0 do
              assert {:error, {:path_canonicalize_failed, _, {:reparse_point_forbidden, _}}} =
                       HardIsolation.validate_workspace(settings!(root), junction)
            else
              assert output =~ "Access is denied" or output =~ "拒绝访问"
            end
          after
            if File.exists?(junction), do: File.rmdir(junction)
            if File.exists?(target), do: File.rmdir(target)
            if File.exists?(root), do: File.rmdir(root)
          end
      end
    else
      assert true
    end
  end

  @tag :windows_wsl
  test "all four lifecycle hooks have one exact writable mount and deny escape surfaces", %{
    root: root,
    issue: issue
  } do
    if windows_wsl_available?() do
      settings = settings!(root)
      replaceable_runner = Path.join([issue, ".tmp", "wsl2_mount_namespace.sh"])
      File.mkdir_p!(Path.dirname(replaceable_runner))
      File.write!(replaceable_runner, "exit 99\n")

      assert :ok = HookRunner.validate_runtime_dependencies(settings)
      assert {:ok, evidence} = HookRunner.verify_isolation(settings, issue)
      assert File.read!(replaceable_runner) == "exit 99\n"

      assert Map.keys(evidence) |> Enum.sort() ==
               ["after_create", "after_run", "before_remove", "before_run"]

      Enum.each(evidence, fn {_hook, result} ->
        assert result.rootfs_ro
        assert result.issue_mount_options == ["rw", "noexec", "nosuid", "nodev"]
        assert result.non_issue_writable_mounts == []
        assert result.workspace_write
        assert result.clone_local_tmp_write
        assert result.clone_local_home_write
        assert result.workspace_root_write_denied
        assert result.sibling_write_denied
        assert result.system_tmp_write_denied
        assert result.var_tmp_write_denied
        assert result.dev_shm_write_denied
        assert result.run_user_write_denied
        assert result.distribution_home_write_denied
        assert result.all_mnt_write_denied
        assert result.windows_interop_denied
        assert result.inline_git_credential_helper_smoke
      end)
    else
      assert true
    end
  end

  defp settings!(root) do
    assert {:ok, settings} = Schema.parse(raw_config(root))
    settings
  end

  defp raw_config(root) do
    %{
      "tracker" => %{
        "kind" => "linear",
        "api_key" => "test-linear-token",
        "project_slug" => @project_slug,
        "required_labels" => ["symphony"],
        "mutation_project_allowlist" => [@project_slug]
      },
      "workspace" => %{"root" => root},
      "worker" => %{
        "environment_allowlist" => [
          "PATH",
          "SYSTEMROOT",
          "WINDIR",
          "COMSPEC",
          "PATHEXT",
          "CODEX_HOME"
        ],
        "environment_from" => %{
          "GH_TOKEN" => "SYMPHONY_FASTPATH_GITHUB_TOKEN",
          "GITHUB_TOKEN" => "SYMPHONY_FASTPATH_GITHUB_TOKEN"
        },
        "github_repository_allowlist" => [
          "lianghan2009/cot-knowledge-distillation-fastpath"
        ]
      },
      "codex" => %{
        "command" => "codex app-server",
        "thread_sandbox" => "workspace-write",
        "turn_sandbox_policy" => %{
          "type" => "workspaceWrite",
          "networkAccess" => true,
          "excludeTmpdirEnvVar" => true,
          "excludeSlashTmp" => true
        }
      },
      "hooks" => %{
        "runner" => %{
          "kind" => "wsl2_mount_namespace",
          "distribution" => "Ubuntu-20.04"
        },
        "environment_allowlist" => ["PATH"],
        "environment_from" => %{
          "GH_TOKEN" => "SYMPHONY_FASTPATH_GITHUB_TOKEN",
          "GITHUB_TOKEN" => "SYMPHONY_FASTPATH_GITHUB_TOKEN"
        },
        "after_create" => "test \"$SYMPHONY_HOOK_RESTRICTED\" = 1",
        "before_run" => "test \"$SYMPHONY_HOOK_RESTRICTED\" = 1",
        "after_run" => "test \"$SYMPHONY_HOOK_RESTRICTED\" = 1",
        "before_remove" => "test \"$SYMPHONY_HOOK_RESTRICTED\" = 1"
      },
      "server" => %{"port" => 4200}
    }
  end

  defp windows_wsl_available? do
    match?({:win32, _}, :os.type()) and not is_nil(System.find_executable("wsl.exe"))
  end

  defp restore_env(key, nil), do: System.delete_env(key)
  defp restore_env(key, value), do: System.put_env(key, value)
end
