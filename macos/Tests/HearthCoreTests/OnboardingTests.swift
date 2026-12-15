import Foundation
import Testing

@testable import HearthCore

private let serverID = String(repeating: "a", count: 64)
private let environmentID = String(repeating: "b", count: 32)
private let endpointID = String(repeating: "c", count: 64)
private let adminID = String(repeating: "d", count: 64)
private let identity = ServerIdentity(
  serverId: serverID, environment: environmentID, deviceId: endpointID)
private let settings = AppSettings(executablePath: "/usr/bin/true")
private let enrollment = RpcRequest.enrollDevice(
  EnrollDeviceRequest(userId: "sam", endpointId: endpointID, label: "Sam’s laptop"))

private func result(_ json: String, status: Int32 = 0, stderr: String = "") -> ProcessResult {
  ProcessResult(
    terminationStatus: status, terminatedBySignal: false, stdout: Data(json.utf8),
    stderr: Data(stderr.utf8))
}

private actor OnboardingRunner: ProcessRunning {
  private var replies: [ProcessResult]
  private(set) var calls: [ProcessInvocation] = []

  init(_ replies: [ProcessResult]) { self.replies = replies }

  func run(_ invocation: ProcessInvocation) async throws(ProcessRunFailure) -> ProcessResult {
    calls.append(invocation)
    guard !replies.isEmpty else { throw .launchFailed("Unexpected command") }
    return replies.removeFirst()
  }
}

@Suite("Onboarding CLI and profile trust")
struct OnboardingTests {
  let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  private var key: URL { folder.appendingPathComponent("private identity.key") }
  private var invitation: URL { folder.appendingPathComponent("invite.json") }
  private var output: URL { folder.appendingPathComponent("home.json") }
  private var device: OnboardingIdentity { OnboardingIdentity(url: key, endpointId: endpointID) }
  private var config: RpcConfiguration {
    RpcConfiguration(
      executableURL: URL(fileURLWithPath: "/usr/bin/true"), profilePath: "/test/admin profile.json",
      expectedIdentity: ServerIdentity(
        serverId: serverID, environment: environmentID, deviceId: adminID),
      limits: ProcessLimits())
  }
  private func receipt(_ field: String = "profile", endpoint: String = endpointID) -> ProcessResult
  {
    result(
      """
      {"\(field)":"\(output.path)","server_id":"\(serverID)","environment":"\(environmentID)",
       "endpoint_id":"\(endpoint)","user_id":"sam"}
      """)
  }

  @Test func bundledToolRequiresAnExecutableAndFindsSiblingInventory() throws {
    let bundle = folder.appendingPathComponent("Hearth.app")
    let bin = bundle.appendingPathComponent("Contents/Resources/bin")
    try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let tool = bin.appendingPathComponent("hearth")
    try Data().write(to: tool)
    #expect(AppSettings.bundledExecutablePath(in: bundle).isEmpty)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tool.path)
    let configured = AppSettings(executablePath: AppSettings.bundledExecutablePath(in: bundle))
    #expect(configured.executablePath == tool.path)
    #expect(
      configured.resolvedInventoryExecutablePath
        == bin.appendingPathComponent("hearth-inventory").path)
    #expect(
      try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(configured))
        == configured)
  }

  @Test func createOrRecoverPublicEndpointThenJoinAndInspectBeforeRegistration() async throws {
    let publicID = result(#"{"endpoint_id":"\#(endpointID)"}"#)
    let inspector = result(
      #"{"server_id":"\#(serverID)","environment":"\#(environmentID)","device_id":"\#(endpointID)"}"#
    )
    let runner = OnboardingRunner([publicID, publicID, receipt(), inspector])
    let client = RpcClient(
      runner: runner, environment: ChildEnvironment.make(from: ["HEARTH_PROFILE": "other"]))
    for create in [true, false] {
      #expect(
        try await client.deviceIdentity(at: key, create: create, settings: settings) == device)
    }
    let joined = try await client.join(
      identity: device, invitation: invitation, expectedServer: serverID.uppercased(),
      output: output, settings: settings)
    #expect(joined.identity == identity)
    #expect(joined.userId == "sam")
    let calls = await runner.calls
    #expect(
      calls.map(\.arguments) == [
        ["identity", "new", "--path", key.path],
        ["identity", "show", "--path", key.path],
        [
          "join", "--identity", key.path, "--invitation", invitation.path, "--expected-server",
          serverID, "--output", output.path,
        ],
        ["--profile", output.path, "profile-info"],
      ])
    #expect(
      calls.allSatisfy { $0.standardInput.isEmpty && $0.environment["HEARTH_PROFILE"] == nil })
    // A profile must exist at registration time. The app only inspects its path.
    #expect(throws: RpcFailure.self) { try joined.addingServer(named: "Home", to: settings) }
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    try Data().write(to: output)
    let updated = try joined.addingServer(named: " Home ", to: settings)
    #expect(updated.selectedServer?.name == "Home")
    #expect(updated.selectedServer?.identity == identity)
    #expect(updated.profilePath == output.path)
    #expect(throws: RpcFailure.self) { try joined.addingServer(named: "Copy", to: updated) }
  }

  @Test func rejectMalformedPublicIdInvalidPinAndExistingOutput() async throws {
    let runner = OnboardingRunner([result(#"{"endpoint_id":"bogus"}"#)])
    let client = RpcClient(runner: runner)
    await #expect(throws: RpcFailure.self) {
      try await client.deviceIdentity(at: key, create: true, settings: settings)
    }
    await #expect(throws: RpcFailure.self) {
      try await client.join(
        identity: device, invitation: invitation, expectedServer: "",
        output: output, settings: settings)
    }
    await #expect(throws: RpcFailure.cancelled) {
      try await client.join(
        identity: device, invitation: invitation, expectedServer: serverID,
        output: output, settings: settings, shouldLaunch: { false })
    }
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    try Data().write(to: output)
    await #expect(throws: RpcFailure.self) {
      try await client.join(
        identity: device, invitation: invitation, expectedServer: serverID,
        output: output, settings: settings)
    }
    #expect(await runner.calls.count == 1)
  }

  @Test func joinRejectsRecipientSwapOrChangedProfile() async throws {
    let changed = result(
      #"{"server_id":"\#(serverID)","environment":"\#(environmentID)","device_id":"\#(adminID)"}"#)
    for replies in [[receipt(endpoint: adminID)], [receipt(), changed]] {
      let runner = OnboardingRunner(replies)
      await #expect(throws: RpcFailure.self) {
        try await RpcClient(runner: runner).join(
          identity: device, invitation: invitation,
          expectedServer: serverID, output: output, settings: settings)
      }
      #expect(await runner.calls.count == replies.count)
    }
  }

  @Test func inviteUsesOnlyPinnedEnrollmentAndHonorsQueueGate() async throws {
    var unpinned = config
    unpinned.expectedIdentity = nil
    let runner = OnboardingRunner([receipt("invitation")])
    let client = RpcClient(runner: runner)
    await #expect(throws: RpcFailure.self) {
      try await client.submit(enrollment, configuration: unpinned, invitationOutput: output)
    }
    await #expect(throws: RpcFailure.self) {
      try await client.submit(
        .revokeDevice(.init(endpointId: endpointID)), configuration: config,
        invitationOutput: output)
    }
    await #expect(throws: RpcFailure.cancelled) {
      try await client.submit(
        enrollment, configuration: config, invitationOutput: output,
        shouldLaunch: { false })
    }
    #expect(await runner.calls.isEmpty)
    let response = try await client.submit(
      enrollment, configuration: config, invitationOutput: output)
    #expect(response == .updated(true))
    let command = try #require(await runner.calls.first)
    #expect(
      command.arguments == [
        "--profile", config.profilePath, "--expected-server-id", serverID,
        "--expected-environment", environmentID, "--expected-device-id", adminID,
        "invite", "--user-id", "sam", "--endpoint-id", endpointID,
        "--label", "Sam’s laptop", "--output", output.path,
      ])
    #expect(command.standardInput.isEmpty)
  }

  @Test func rejectWrongReceiptAndKeepServerRejectionDistinctFromLostOutput() async throws {
    let denied = result(#"{"ok":false,"error":{"code":"forbidden","message":"denied"}}"#, status: 1)
    let runner = OnboardingRunner([
      receipt("invitation", endpoint: adminID), denied,
      result("bad output", status: 1, stderr: endpointID),
    ])
    let client = RpcClient(runner: runner)
    await #expect(throws: RpcFailure.self) {
      try await client.submit(enrollment, configuration: config, invitationOutput: output)
    }
    await #expect(throws: RpcFailure.server(ServerError(code: .forbidden, message: "denied"))) {
      try await client.submit(enrollment, configuration: config, invitationOutput: output)
    }
    await #expect(
      throws: RpcFailure.processFailed(status: 1, signaled: false, stderr: "[redacted]")
    ) {
      try await client.submit(enrollment, configuration: config, invitationOutput: output)
    }
  }

  @Test func leadingHyphenInLabelCannotBecomeACLIOption() async throws {
    let request = RpcRequest.enrollDevice(
      EnrollDeviceRequest(userId: "sam", endpointId: endpointID, label: "--help"))
    let runner = OnboardingRunner([receipt("invitation")])
    _ = try await RpcClient(runner: runner).submit(
      request, configuration: config, invitationOutput: output)
    let call = try #require(await runner.calls.first)
    #expect(call.arguments.contains("--label=--help"))
    #expect(!call.arguments.contains("--help"))
  }
}
