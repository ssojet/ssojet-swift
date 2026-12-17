import Foundation
import XCTest

@testable import SSOJet

#if canImport(FoundationNetworking)
  import FoundationNetworking
#endif
#if canImport(Glibc)
  import Glibc
#elseif canImport(Darwin)
  import Darwin
#endif

/// A one-request HTTP server on 127.0.0.1, to exercise the real transport.
final class OneShotServer: @unchecked Sendable {
  let port: UInt16
  private let fd: Int32
  private let reply: String
  private let received = LockedBox<String>("")
  private let done = DispatchSemaphore(value: 0)

  init(reply: String) throws {
    self.reply = reply
    #if canImport(Glibc)
      let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
    #else
      let fd = socket(AF_INET, SOCK_STREAM, 0)
    #endif
    guard fd >= 0 else { throw TestFailure("socket") }
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let bound = withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    guard bound == 0, listen(fd, 1) == 0 else { throw TestFailure("bind/listen") }
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    port = UInt16(bigEndian: addr.sin_port)
    self.fd = fd
    let reply = self.reply
    let received = self.received
    let done = self.done
    Thread.detachNewThread {
      let client = accept(fd, nil, nil)
      if client >= 0 {
        var buffer = [UInt8](repeating: 0, count: 65536)
        var request = ""
        while !request.contains("\r\n\r\n") {
          let n = read(client, &buffer, buffer.count)
          if n <= 0 { break }
          request += String(decoding: buffer[0..<n], as: UTF8.self)
        }
        received.set(request)
        let bytes = Array(reply.utf8)
        _ = bytes.withUnsafeBytes { write(client, $0.baseAddress, bytes.count) }
        close(client)
      }
      done.signal()
    }
  }

  var request: String {
    _ = done.wait(timeout: .now() + 5)
    return received.value
  }

  deinit { close(fd) }
}

final class URLSessionTransportTests: XCTestCase {
  func testSendsRequestAndReadsResponse() async throws {
    let body = #"{"ok":true}"#
    let server = try OneShotServer(
      reply:
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
    )
    let response = try await URLSessionTransport().send(
      HTTPRequest(
        method: "POST", url: URL(string: "http://127.0.0.1:\(server.port)/oauth2/token")!,
        headers: ["Content-Type": "application/x-www-form-urlencoded", "X-Test": "1"],
        body: Data("a=b".utf8), timeout: 5))
    XCTAssertEqual(response.status, 200)
    XCTAssertEqual(String(decoding: response.body, as: UTF8.self), body)
    let request = server.request.lowercased()
    XCTAssertTrue(request.hasPrefix("post /oauth2/token http/1.1"))
    XCTAssertTrue(request.contains("x-test: 1"))
    XCTAssertFalse(request.contains("cookie"))
  }

  func testDoesNotFollowRedirects() async throws {
    let server = try OneShotServer(
      reply:
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:9/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    let response = try await URLSessionTransport().send(
      HTTPRequest(
        method: "POST", url: URL(string: "http://127.0.0.1:\(server.port)/oauth2/token")!,
        headers: [:], body: Data("code=secret".utf8), timeout: 5))
    XCTAssertEqual(response.status, 307, "the redirect is returned, not followed")
  }

  /// The real transport, against a port nothing listens on.
  func testReportsConnectionFailure() async {
    let request = HTTPRequest(
      method: "GET", url: URL(string: "http://127.0.0.1:9/")!, headers: [:], body: nil, timeout: 2)
    do {
      _ = try await URLSessionTransport().send(request)
      XCTFail("connected")
    } catch {
      XCTAssertNotNil(error)
    }
  }
}
