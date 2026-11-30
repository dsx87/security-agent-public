import Foundation

public enum XPCCodec {
    /// Returns empty `Data` if encoding fails; the peer then decodes it as `.invalidInput`.
    public static func encode<T: Encodable>(_ value: T) -> Data {
        (try? JSONEncoder().encode(value)) ?? Data()
    }

    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws(XPCError) -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw XPCError(code: .invalidInput, message: "malformed \(T.self)")
        }
    }
}
