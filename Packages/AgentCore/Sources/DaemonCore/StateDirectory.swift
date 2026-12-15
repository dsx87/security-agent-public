import Foundation

public enum StateDirectory {
    /// Deletes the directory and everything in it; a missing directory is already swept.
    public static func sweep(_ url: URL) throws {
        do {
            try FileManager.default.removeItem(at: url)
        } catch CocoaError.fileNoSuchFile {
            return
        }
    }
}
