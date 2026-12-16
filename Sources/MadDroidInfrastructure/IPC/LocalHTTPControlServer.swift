import Foundation
import MadDroidDomain
import Network

public enum HTTPMethodKind: String, Sendable {
    case get = "GET"
    case post = "POST"
    case delete = "DELETE"
}

public struct HTTPRequestMessage: Sendable {
    public let method: HTTPMethodKind
    public let path: String
    public let body: Data

    public init(method: HTTPMethodKind, path: String, body: Data) {
        self.method = method
        self.path = path
        self.body = body
    }
}

public struct HTTPResponseMessage: Sendable {
    public let statusCode: Int
    public let statusText: String
    public let body: Data

    public init(statusCode: Int, statusText: String, body: Data) {
        self.statusCode = statusCode
        self.statusText = statusText
        self.body = body
    }

    public static func json<T: Encodable>(_ value: T, statusCode: Int = 200, statusText: String = "OK") throws -> HTTPResponseMessage {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let encoded = try encoder.encode(value)
        return HTTPResponseMessage(statusCode: statusCode, statusText: statusText, body: encoded)
    }
}

public final class LocalHTTPControlServer: @unchecked Sendable {
    public typealias RouteHandler = @Sendable (HTTPRequestMessage) async throws -> HTTPResponseMessage

    private let port: UInt16
    private let handler: RouteHandler
    private let queue = DispatchQueue(label: "maddroid.http.control")
    private var listener: NWListener?

    public init(port: UInt16, handler: @escaping RouteHandler) {
        self.port = port
        self.handler = handler
    }

    public func start() throws {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw MadDroidError.networkServerFailed(port: port, reason: "Invalid port \(port)")
        }

        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: nwPort
        )

        let createdListener: NWListener
        do {
            createdListener = try NWListener(using: parameters)
        } catch {
            throw MadDroidError.networkServerFailed(port: port, reason: error.localizedDescription)
        }

        createdListener.newConnectionHandler = { [handler, queue] connection in
            connection.start(queue: queue)
            Self.handle(connection: connection, handler: handler)
        }

        createdListener.start(queue: queue)
        self.listener = createdListener
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    private static func handle(connection: NWConnection, handler: @escaping RouteHandler) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1_048_576) { data, _, _, error in
            if error != nil {
                connection.cancel()
                return
            }
            guard let data, let request = parseRequest(data) else {
                sendRaw(
                    connection: connection,
                    response: HTTPResponseMessage(
                        statusCode: 400,
                        statusText: "Bad Request",
                        body: Data("{\"error\":\"malformed_http_request\"}".utf8)
                    )
                )
                return
            }

            Task {
                do {
                    let response = try await handler(request)
                    sendRaw(connection: connection, response: response)
                } catch {
                    let message = "{\"error\":\"\(error)\"}"
                    sendRaw(
                        connection: connection,
                        response: HTTPResponseMessage(
                            statusCode: 500,
                            statusText: "Internal Server Error",
                            body: Data(message.utf8)
                        )
                    )
                }
            }
        }
    }

    private static func parseRequest(_ data: Data) -> HTTPRequestMessage? {
        guard let separator = data.range(of: Data("\r\n\r\n".utf8)) else {
            return nil
        }
        let headerData = data[..<separator.lowerBound]
        let bodyData = data[separator.upperBound...]
        let headerText = String(decoding: headerData, as: UTF8.self)
        guard let firstLine = headerText.split(separator: "\r\n").first else {
            return nil
        }
        let tokens = firstLine.split(separator: " ")
        guard tokens.count >= 2,
              let method = HTTPMethodKind(rawValue: String(tokens[0])) else {
            return nil
        }
        return HTTPRequestMessage(method: method, path: String(tokens[1]), body: Data(bodyData))
    }

    private static func sendRaw(connection: NWConnection, response: HTTPResponseMessage) {
        let header = """
        HTTP/1.1 \(response.statusCode) \(response.statusText)\r
        Content-Type: application/json; charset=utf-8\r
        Content-Length: \(response.body.count)\r
        Connection: close\r
        \r\n
        """
        var wire = Data(header.utf8)
        wire.append(response.body)
        connection.send(content: wire, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }
}
