defmodule SymphonyElixir.HardIsolationTest do
  use ExUnit.Case, async: false

  alias SymphonyElixir.Config.Schema
  alias SymphonyElixir.Codex.AppServer
  alias SymphonyElixir.Linear.Client

  alias SymphonyElixir.{
    AgentRunner,
    CLI,
    Config,
    EnvironmentPolicy,
    HardIsolation,
    HookRunner,
    HttpServer,
    Orchestrator,
    Preflight,
    PromptBuilder,
    Redaction,
    StatusDashboard,
    Workflow,
    Workspace
  }

  @project_id "c59d2858-460c-4973-af58-20fdf32356bd"
  @project_slug "cot-knowledge-distillation-fastpath-44639ba3872a"

  setup do
    root =
      Path.join(
        System.tmp_dir!(),
        "symphony-fastpath-isolation-#{System.unique_integer([:positive])}"
      )

    issue = Path.join(root, ".preflight-fastpath-0123456789abcdef0123456789abcdef")
    codex_home = Path.join(root, "codex-home")
    codex_binary = System.find_executable("cmd.exe") || System.find_executable("escript")
    wsl_binary = System.find_executable("wsl.exe") || codex_binary
    File.mkdir_p!(issue)
    File.mkdir_p!(codex_home)
    File.write!(Path.join(codex_home, "config.toml"), "default_permissions = \"symphony-fastpath-v1\"\n")

    previous_codex_home_config = System.get_env("SYMPHONY_CODEX_HOME_CONFIG")
    previous_codex_home_config_sha256 = System.get_env("SYMPHONY_CODEX_HOME_CONFIG_SHA256")
    previous_codex_binary = System.get_env("SYMPHONY_CODEX_BINARY")
    previous_codex_binary_sha256 = System.get_env("SYMPHONY_CODEX_BINARY_SHA256")
    previous_python_binary = System.get_env("SYMPHONY_PYTHON_BINARY")
    previous_python_binary_sha256 = System.get_env("SYMPHONY_PYTHON_BINARY_SHA256")
    previous_wsl_binary = System.get_env("SYMPHONY_WSL_BINARY")
    previous_wsl_binary_sha256 = System.get_env("SYMPHONY_WSL_BINARY_SHA256")
    System.put_env("SYMPHONY_CODEX_HOME_CONFIG", Path.join(codex_home, "config.toml"))

    codex_home_config_sha256 =
      codex_home
      |> Path.join("config.toml")
      |> File.read!()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    System.put_env("SYMPHONY_CODEX_HOME_CONFIG_SHA256", codex_home_config_sha256)
    System.put_env("SYMPHONY_CODEX_BINARY", codex_binary)

    codex_binary_sha256 =
      codex_binary
      |> File.read!()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    System.put_env("SYMPHONY_CODEX_BINARY_SHA256", codex_binary_sha256)
    System.put_env("SYMPHONY_PYTHON_BINARY", codex_binary)
    System.put_env("SYMPHONY_PYTHON_BINARY_SHA256", codex_binary_sha256)
    System.put_env("SYMPHONY_WSL_BINARY", wsl_binary)

    wsl_binary_sha256 =
      wsl_binary
      |> File.read!()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    System.put_env("SYMPHONY_WSL_BINARY_SHA256", wsl_binary_sha256)

    on_exit(fn ->
      restore_env("SYMPHONY_CODEX_HOME_CONFIG", previous_codex_home_config)
      restore_env("SYMPHONY_CODEX_HOME_CONFIG_SHA256", previous_codex_home_config_sha256)
      restore_env("SYMPHONY_CODEX_BINARY", previous_codex_binary)
      restore_env("SYMPHONY_CODEX_BINARY_SHA256", previous_codex_binary_sha256)
      restore_env("SYMPHONY_PYTHON_BINARY", previous_python_binary)
      restore_env("SYMPHONY_PYTHON_BINARY_SHA256", previous_python_binary_sha256)
      restore_env("SYMPHONY_WSL_BINARY", previous_wsl_binary)
      restore_env("SYMPHONY_WSL_BINARY_SHA256", previous_wsl_binary_sha256)
      File.rm_rf(root)
    end)

    {:ok, root: root, issue: issue, codex_home: codex_home}
  end

  test "hard profile selects named permissions and rejects all legacy sandbox fields", %{
    root: root,
    issue: issue
  } do
    settings = settings!(root)

    assert {:ok, workspace} = HardIsolation.validate_workspace(settings, issue)
    assert workspace.issue == Path.expand(issue)
    assert workspace.root == Path.expand(root)
    assert workspace.issue_identity.canonical_path == Path.expand(issue)

    assert {:ok, nil} = Schema.resolve_runtime_turn_sandbox_policy(settings, issue)
    assert settings.codex.thread_sandbox == nil
    assert settings.codex.turn_sandbox_policy == nil
    assert settings.codex.permission_profile["id"] == "symphony-fastpath-v1"

    bad_policy = put_in(raw_config(root), ["codex", "thread_sandbox"], "workspace-write")
    assert {:ok, bad_settings} = Schema.parse(bad_policy, resolve_secrets: false)

    assert {:error, {:legacy_thread_sandbox_forbidden, "workspace-write"}} =
             HardIsolation.validate_settings(bad_settings, :preflight)
  end

  test "named profile app-server params never mix legacy sandbox fields" do
    policies = %{
      approval_policy: "never",
      thread_sandbox: nil,
      turn_sandbox_policy: nil,
      permission_profile: %{
        "id" => "symphony-fastpath-v1",
        "thread_start_field" => "permissions",
        "turn_start_field" => "permissions",
        "command_exec_field" => "permissionProfile"
      }
    }

    issue = %{identifier: "KEV-44", title: "Fastpath", project_id: @project_id, project_slug: @project_slug}
    thread = AppServer.thread_start_params("C:/issue", policies, issue)

    assert thread["permissions"] == "symphony-fastpath-v1"
    refute Map.has_key?(thread, "sandbox")

    turn =
      AppServer.turn_start_params(
        "thread",
        "prompt",
        issue,
        "C:/issue",
        "never",
        nil,
        policies.permission_profile
      )

    assert turn["permissions"] == "symphony-fastpath-v1"
    refute Map.has_key?(turn, "sandboxPolicy")
    refute AppServer.auto_approve_requests?(policies)

    assert AppServer.auto_approve_requests?(%{
             approval_policy: "never",
             permission_profile: nil
           })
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

  test "secret-free schema parsing never resolves an arbitrary tracker environment reference", %{
    root: root
  } do
    previous = System.get_env("ANOTHER_SECRET")
    on_exit(fn -> restore_env("ANOTHER_SECRET", previous) end)
    System.put_env("ANOTHER_SECRET", "must-not-be-loaded")

    config = put_in(raw_config(root), ["tracker", "api_key"], "$ANOTHER_SECRET")
    assert {:ok, settings} = Schema.parse(config, resolve_secrets: false)
    assert settings.tracker.api_key == "$ANOTHER_SECRET"
    refute inspect(settings) =~ "must-not-be-loaded"

    assert {:error, :hard_isolation_requires_linear_api_key_environment_reference} =
             HardIsolation.validate_settings(settings, :preflight)
  end

  test "hard profile sends Linear credentials only to the exact trusted endpoint", %{root: root} do
    config =
      put_in(
        raw_config(root),
        ["tracker", "endpoint"],
        "https://redirector.invalid/graphql"
      )

    assert {:ok, settings} = Schema.parse(config, resolve_secrets: false)

    assert {:error, {:unsafe_tracker_endpoint, "https://redirector.invalid/graphql", "https://api.linear.app/graphql"}} =
             HardIsolation.validate_settings(settings, :preflight)
  end

  test "hard profile rejects command suffixes and remote worker configuration", %{root: root} do
    command_config =
      put_in(
        raw_config(root),
        ["codex", "command"],
        "exec \"$SYMPHONY_CODEX_BINARY\" app-server; echo unsafe"
      )

    assert {:ok, command_settings} = Schema.parse(command_config, resolve_secrets: false)

    assert {:error, {:unsafe_codex_command, _, _}} =
             HardIsolation.validate_settings(command_settings, :preflight)

    remote_config = put_in(raw_config(root), ["worker", "ssh_hosts"], ["worker-01"])
    assert {:ok, remote_settings} = Schema.parse(remote_config, resolve_secrets: false)

    assert {:error, {:unsafe_hook_runner, :ssh_workers_not_supported}} =
             HardIsolation.validate_settings(remote_settings, :runtime)
  end

  test "worker refuses Codex binary identity drift", %{root: root, issue: issue} do
    settings = settings!(root)
    previous_sha256 = System.get_env("SYMPHONY_CODEX_BINARY_SHA256")
    System.put_env("SYMPHONY_CODEX_BINARY_SHA256", String.duplicate("0", 64))

    on_exit(fn -> restore_env("SYMPHONY_CODEX_BINARY_SHA256", previous_sha256) end)

    assert {:error, {:unsafe_codex_binary, {:codex_binary_sha256_mismatch, _}, _}} =
             EnvironmentPolicy.resolve_preflight(settings, :worker, issue)
  end

  test "worker refuses Python binary identity drift", %{root: root, issue: issue} do
    settings = settings!(root)
    previous_sha256 = System.get_env("SYMPHONY_PYTHON_BINARY_SHA256")
    System.put_env("SYMPHONY_PYTHON_BINARY_SHA256", String.duplicate("0", 64))

    on_exit(fn -> restore_env("SYMPHONY_PYTHON_BINARY_SHA256", previous_sha256) end)

    assert {:error, {:unsafe_python_binary, {:binary_sha256_mismatch, _}, _}} =
             EnvironmentPolicy.resolve_preflight(settings, :worker, issue)
  end

  test "restricted worker ignores PATH executable shadows and revalidates the pinned Codex binary", %{
    root: root,
    issue: issue
  } do
    settings = settings!(root)
    previous_path = System.get_env("PATH")
    shadow_root = Path.join([root, "shadow", "git", "usr", "bin"])
    File.mkdir_p!(shadow_root)
    File.write!(Path.join(shadow_root, "bash.exe"), "synthetic executable shadow")
    System.put_env("PATH", shadow_root)
    on_exit(fn -> restore_env("PATH", previous_path) end)

    assert {:ok, environment} = EnvironmentPolicy.resolve_preflight(settings, :worker, issue)
    assert {:ok, pinned_binary} = EnvironmentPolicy.locked_codex_binary(environment)
    assert pinned_binary == System.fetch_env!("SYMPHONY_CODEX_BINARY")
    refute String.starts_with?(Path.expand(pinned_binary), Path.expand(shadow_root))
  end

  test "restricted hook refuses WSL bootstrap identity drift before execution", %{
    root: root,
    issue: issue
  } do
    settings = settings!(root)
    previous_sha256 = System.get_env("SYMPHONY_WSL_BINARY_SHA256")
    System.put_env("SYMPHONY_WSL_BINARY_SHA256", String.duplicate("0", 64))
    on_exit(fn -> restore_env("SYMPHONY_WSL_BINARY_SHA256", previous_sha256) end)

    assert {:error, {:unsafe_wsl_binary, {:binary_sha256_mismatch, _}, _}} =
             EnvironmentPolicy.resolve_preflight(settings, :hook, issue)
  end

  test "synthetic credential values are removed from nested log and dashboard payloads" do
    secret = "synthetic-fastpath-token-123"

    assert %{
             message: "before [REDACTED] after",
             nested: {:error, ["[REDACTED]"]}
           } =
             Redaction.redact(
               %{
                 message: "before #{secret} after",
                 nested: {:error, [secret]}
               },
               [secret]
             )
  end

  test "hard runtime remains fail-closed until worker credential reads are isolated", %{
    root: root
  } do
    settings = settings!(root)
    assert :ok = HardIsolation.validate_settings(settings, :preflight)

    assert {:error, {:worker_read_isolation_gate_blocked, :named_permission_profile_backend_and_attestation_required}} =
             HardIsolation.validate_settings(settings, :runtime)
  end

  test "public side-effect entry points refuse before command, file, port, or network work", %{
    root: root,
    issue: issue_path
  } do
    workflow_path = Path.join(root, "BLOCKED_WORKFLOW.md")
    previous_workflow_path = Workflow.workflow_file_path()
    sentinel = Path.join(issue_path, "must-not-exist.txt")

    File.write!(
      workflow_path,
      "---\n#{Jason.encode!(raw_config(root))}\n---\nBlocked runtime test\n"
    )

    workflow_sha256 =
      workflow_path
      |> File.read!()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    previous_require_hard = System.get_env("SYMPHONY_REQUIRE_HARD_ISOLATION")
    previous_workflow_sha256 = System.get_env("SYMPHONY_WORKFLOW_SHA256")

    System.put_env("SYMPHONY_REQUIRE_HARD_ISOLATION", "1")
    System.put_env("SYMPHONY_WORKFLOW_SHA256", workflow_sha256)

    on_exit(fn ->
      restore_env("SYMPHONY_REQUIRE_HARD_ISOLATION", previous_require_hard)
      restore_env("SYMPHONY_WORKFLOW_SHA256", previous_workflow_sha256)
      Workflow.set_workflow_file_path(previous_workflow_path)
    end)

    assert :ok = Workflow.set_workflow_file_path(workflow_path)

    blocker =
      {:worker_read_isolation_gate_blocked, :named_permission_profile_backend_and_attestation_required}

    blocked = {:error, blocker}
    root_entries_before = root |> File.ls!() |> Enum.sort()
    issue = %{id: "issue-id", identifier: "KEV-44", title: "Fastpath"}

    assert ^blocked = Config.runtime_admission()
    assert ^blocked = SymphonyElixir.start_link(name: unique_name(:blocked_orchestrator))
    assert ^blocked = SymphonyElixir.Application.start(:normal, [])
    assert {:stop, {:runtime_admission_refused, ^blocker}} = Orchestrator.init([])
    assert ^blocked = AppServer.start_session(issue_path, issue: issue)
    assert ^blocked = AppServer.run_turn(%{}, "blocked", issue)
    assert ^blocked = Workspace.create_for_issue(issue)
    assert ^blocked = Workspace.run_before_run_hook(issue_path, issue)
    assert ^blocked = Workspace.run_after_run_hook(issue_path, issue)
    assert ^blocked = Workspace.remove_issue_workspaces(issue.identifier)

    assert {:error, {:runtime_admission_refused, ^blocker}, ""} =
             Workspace.remove(issue_path)

    assert ^blocked = HttpServer.start_link(port: 0)
    assert ^blocked = StatusDashboard.start_link(name: unique_name(:blocked_dashboard))
    assert ^blocked = SymphonyElixir.Tracker.fetch_candidate_issues()

    assert ^blocked =
             Client.graphql("query Blocked { viewer { id } }", %{},
               request_fun: fn _payload, _headers ->
                 send(self(), :unexpected_linear_request)
                 {:ok, %{status: 200, body: %{}}}
               end
             )

    assert_raise RuntimeError, ~r/Runtime admission refused/, fn ->
      AgentRunner.run(issue)
    end

    assert {hook_message, 126} =
             HookRunner.run("printf unsafe > must-not-exist.txt", issue_path)

    assert hook_message =~ "runtime admission refused"
    refute_receive :unexpected_linear_request
    refute File.exists?(sentinel)
    assert issue_path |> Path.join(".tmp") |> File.exists?() == false
    assert root |> File.ls!() |> Enum.sort() == root_entries_before
  end

  test "required hard process rejects workflow downgrade and byte drift", %{root: root} do
    workflow_path = Path.join(root, "PINNED_WORKFLOW.md")
    previous_workflow_path = Workflow.workflow_file_path()
    previous_require_hard = System.get_env("SYMPHONY_REQUIRE_HARD_ISOLATION")
    previous_workflow_sha256 = System.get_env("SYMPHONY_WORKFLOW_SHA256")

    downgraded_config = put_in(raw_config(root), ["hooks", "runner"], nil)
    content = "---\n#{Jason.encode!(downgraded_config)}\n---\nDowngrade test\n"
    File.write!(workflow_path, content)
    sha256 = :crypto.hash(:sha256, content) |> Base.encode16(case: :lower)

    System.put_env("SYMPHONY_REQUIRE_HARD_ISOLATION", "1")
    System.put_env("SYMPHONY_WORKFLOW_SHA256", sha256)

    on_exit(fn ->
      restore_env("SYMPHONY_REQUIRE_HARD_ISOLATION", previous_require_hard)
      restore_env("SYMPHONY_WORKFLOW_SHA256", previous_workflow_sha256)
      Workflow.set_workflow_file_path(previous_workflow_path)
    end)

    assert :ok = Workflow.set_workflow_file_path(workflow_path)
    assert {:error, :hard_isolation_required_by_process} = Config.runtime_admission()

    File.write!(workflow_path, content <> "drift")

    assert {:error, {:workflow_sha256_mismatch, mismatch}} = Config.runtime_admission()
    assert mismatch.expected == sha256
    refute mismatch.actual == mismatch.expected

    assert_raise ArgumentError, ~r/workflow_sha256_mismatch/, fn ->
      Config.workflow_prompt()
    end

    issue = %SymphonyElixir.Linear.Issue{identifier: "KEV-44", title: "Fastpath"}

    assert_raise RuntimeError, ~r/workflow_sha256_mismatch/, fn ->
      PromptBuilder.build_prompt(issue)
    end
  end

  test "hard Linear reads reject returned issues from a different project", %{root: root} do
    workflow_path = Path.join(root, "HARD_LINEAR_SCOPE_WORKFLOW.md")
    previous_workflow_path = Workflow.workflow_file_path()

    File.write!(
      workflow_path,
      "---\n#{Jason.encode!(raw_config(root))}\n---\nLinear scope test\n"
    )

    on_exit(fn -> Workflow.set_workflow_file_path(previous_workflow_path) end)
    assert :ok = Workflow.set_workflow_file_path(workflow_path)

    graphql_fun = fn _query, _variables ->
      {:ok,
       %{
         "data" => %{
           "issues" => %{
             "nodes" => [
               %{
                 "id" => "wrong-project-id",
                 "identifier" => "OTHER-1",
                 "title" => "Wrong project",
                 "state" => %{"name" => "Todo"},
                 "project" => %{"id" => "other-uuid", "slugId" => "other-project"},
                 "labels" => %{"nodes" => []},
                 "inverseRelations" => %{"nodes" => []}
               }
             ]
           }
         }
       }}
    end

    assert {:error, {:linear_issue_project_scope_mismatch, [denied]}} =
             Client.fetch_issue_states_by_ids_for_test(["wrong-project-id"], graphql_fun)

    assert denied.project_id == "other-uuid"
    assert denied.project_slug == "other-project"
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
        {:error, {:worker_read_isolation_gate_blocked, :named_permission_profile_backend_and_attestation_required}}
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
    assert environment.values["CODEX_HOME"] == Path.join([issue, ".tmp", "codex-home"])

    assert environment.values["SYMPHONY_PYTHON_BINARY"] ==
             System.fetch_env!("SYMPHONY_PYTHON_BINARY")

    assert environment.values["SYMPHONY_PYTHON_BINARY_SHA256"] ==
             System.fetch_env!("SYMPHONY_PYTHON_BINARY_SHA256")

    refute Map.has_key?(environment.values, "SYMPHONY_CODEX_HOME_CONFIG")
    refute Map.has_key?(environment.values, "SYMPHONY_CODEX_HOME_CONFIG_SHA256")

    assert :ok = EnvironmentPolicy.prepare_clone_local_files(environment)
    assert File.read!(environment.values["GIT_CONFIG_GLOBAL"]) == ""

    assert File.read!(Path.join(environment.values["CODEX_HOME"], "config.toml")) ==
             File.read!(System.fetch_env!("SYMPHONY_CODEX_HOME_CONFIG"))

    runtime_config = Path.join(environment.values["CODEX_HOME"], "config.toml")
    File.write!(runtime_config, "# synthetic cross-turn tamper\n")

    assert {:error, {:unsafe_runtime_codex_home, {:runtime_codex_config_sha256_mismatch, _actual_sha256}, _runtime_home}} =
             EnvironmentPolicy.prepare_clone_local_files(environment)

    File.write!(runtime_config, File.read!(System.fetch_env!("SYMPHONY_CODEX_HOME_CONFIG")))
    assert :ok = EnvironmentPolicy.prepare_clone_local_files(environment)

    runtime_auth = Path.join(environment.values["CODEX_HOME"], "auth.json")
    File.write!(runtime_auth, "synthetic-only")

    assert {:error, {:unsafe_runtime_codex_home, :runtime_codex_home_contains_auth, _}} =
             EnvironmentPolicy.prepare_clone_local_files(environment)

    File.rm!(runtime_auth)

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

  test "worker environment refuses a missing or credential-bearing CODEX_HOME", %{
    root: root,
    issue: issue,
    codex_home: codex_home
  } do
    previous = System.get_env("SYMPHONY_CODEX_HOME_CONFIG")
    settings = settings!(root)

    System.delete_env("SYMPHONY_CODEX_HOME_CONFIG")

    assert {:error, :dedicated_codex_home_required} =
             EnvironmentPolicy.resolve_preflight(settings, :worker, issue)

    System.put_env("SYMPHONY_CODEX_HOME_CONFIG", Path.join(codex_home, "config.toml"))
    File.write!(Path.join(codex_home, "auth.json"), "synthetic-only")

    assert {:error, {:unsafe_codex_home, :codex_home_contains_auth, _}} =
             EnvironmentPolicy.resolve_preflight(settings, :worker, issue)

    File.rm!(Path.join(codex_home, "auth.json"))
    restore_env("SYMPHONY_CODEX_HOME_CONFIG", previous)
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
               project_id: @project_id,
               project_slug: @project_slug
             })

    assert {:error, {:tracker_mutation_project_denied, denied, expected}} =
             HardIsolation.authorize_tracker_mutation(settings, %{
               id: "issue-id",
               project_id: @project_id,
               project_slug: "other-project"
             })

    assert denied.project_slug == "other-project"
    assert expected.project_id == @project_id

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
    assert {:ok, settings} = Schema.parse(raw_config(root), resolve_secrets: false)
    settings
  end

  defp raw_config(root) do
    %{
      "tracker" => %{
        "kind" => "linear",
        "api_key" => "$LINEAR_API_KEY",
        "project_id" => @project_id,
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
          "SYMPHONY_CODEX_HOME_CONFIG",
          "SYMPHONY_CODEX_HOME_CONFIG_SHA256",
          "SYMPHONY_CODEX_BINARY",
          "SYMPHONY_CODEX_BINARY_SHA256",
          "SYMPHONY_PYTHON_BINARY",
          "SYMPHONY_PYTHON_BINARY_SHA256"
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
        "command" => "exec \"$SYMPHONY_CODEX_BINARY\" app-server",
        "permission_profile" => %{
          "id" => "symphony-fastpath-v1",
          "thread_start_field" => "permissions",
          "turn_start_field" => "permissions",
          "command_exec_field" => "permissionProfile"
        }
      },
      "hooks" => %{
        "runner" => %{
          "kind" => "wsl2_mount_namespace",
          "distribution" => "Ubuntu-20.04"
        },
        "environment_allowlist" => [
          "PATH",
          "SYMPHONY_WSL_BINARY",
          "SYMPHONY_WSL_BINARY_SHA256"
        ],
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

  defp unique_name(prefix) do
    String.to_atom("#{prefix}_#{System.unique_integer([:positive])}")
  end
end
