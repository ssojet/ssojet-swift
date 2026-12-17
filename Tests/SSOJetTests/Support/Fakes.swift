import Foundation

@testable import SSOJet

/// A mutable clock.
final class TestClock: @unchecked Sendable {
  private let lock = NSLock()
  private var value: Date

  init(_ start: Date = Date(timeIntervalSince1970: 1_800_000_000)) { value = start }

  var now: Date {
    lock.lock()
    defer { lock.unlock() }
    return value
  }

  func advance(_ seconds: TimeInterval) {
    lock.lock()
    value = value.addingTimeInterval(seconds)
    lock.unlock()
  }
}

/// An in-memory TokenStore with failure injection.
final class MemoryTokenStore: TokenStore, @unchecked Sendable {
  private let lock = NSLock()
  private var items: [String: Data] = [:]
  var failReads = false
  var failWrites = false
  var failDeletes = false

  struct Failure: Error {}

  func read(_ key: String) throws -> Data? {
    lock.lock()
    defer { lock.unlock() }
    if failReads { throw Failure() }
    return items[key]
  }

  func write(_ data: Data, for key: String) throws {
    lock.lock()
    defer { lock.unlock() }
    if failWrites { throw Failure() }
    items[key] = data
  }

  func delete(_ key: String) throws {
    lock.lock()
    defer { lock.unlock() }
    if failDeletes { throw Failure() }
    items[key] = nil
  }

  var keys: [String] {
    lock.lock()
    defer { lock.unlock() }
    return items.keys.sorted()
  }

  func raw(_ key: String) -> Data? {
    lock.lock()
    defer { lock.unlock() }
    return items[key]
  }

  func setRaw(_ key: String, _ data: Data?) {
    lock.lock()
    items[key] = data
    lock.unlock()
  }
}

/// A transport that answers from a handler and records every request.
final class MockTransport: HTTPTransport, @unchecked Sendable {
  typealias Handler = @Sendable (HTTPRequest) async throws -> HTTPResponse
  private let lock = NSLock()
  private var handler: Handler
  private var recorded: [HTTPRequest] = []

  init(_ handler: @escaping Handler) { self.handler = handler }

  func setHandler(_ handler: @escaping Handler) {
    lock.lock()
    self.handler = handler
    lock.unlock()
  }

  var requests: [HTTPRequest] {
    lock.lock()
    defer { lock.unlock() }
    return recorded
  }

  func requests(to path: String) -> [HTTPRequest] {
    requests.filter { $0.url.path == path }
  }

  func send(_ request: HTTPRequest) async throws -> HTTPResponse {
    let h: Handler = lock.locked {
      recorded.append(request)
      return handler
    }
    return try await h(request)
  }
}

/// A browser that answers with whatever the test decides.
final class FakeAuthenticator: WebAuthenticator, @unchecked Sendable {
  typealias Handler = @Sendable (URL, CallbackTarget, Bool) async throws -> WebAuthenticationResult
  private let lock = NSLock()
  private var handler: Handler
  private var calls: [(URL, CallbackTarget, Bool)] = []

  init(_ handler: @escaping Handler) { self.handler = handler }

  func setHandler(_ handler: @escaping Handler) {
    lock.lock()
    self.handler = handler
    lock.unlock()
  }

  var invocations: [(url: URL, callback: CallbackTarget, ephemeral: Bool)] {
    lock.lock()
    defer { lock.unlock() }
    return calls.map { ($0.0, $0.1, $0.2) }
  }

  func authenticate(url: URL, callback: CallbackTarget, prefersEphemeralSession: Bool)
    async throws -> WebAuthenticationResult
  {
    let h: Handler = lock.locked {
      calls.append((url, callback, prefersEphemeralSession))
      return handler
    }
    return try await h(url, callback, prefersEphemeralSession)
  }
}

func queryItems(_ url: URL) -> [String: String] {
  let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
  var out: [String: String] = [:]
  for item in comps?.queryItems ?? [] { out[item.name] = item.value ?? "" }
  return out
}

func formBody(_ request: HTTPRequest) -> [String: String] {
  (try? FormEncoding.decode(String(decoding: request.body ?? Data(), as: UTF8.self))) ?? [:]
}

func json(_ value: JSONValue) -> Data {
  try! JSONEncoder().encode(value)
}

func response(_ status: Int, _ value: JSONValue) -> HTTPResponse {
  HTTPResponse(status: status, body: json(value))
}

extension NSLock {
  func locked<T>(_ body: () throws -> T) rethrows -> T {
    lock()
    defer { unlock() }
    return try body()
  }
}
