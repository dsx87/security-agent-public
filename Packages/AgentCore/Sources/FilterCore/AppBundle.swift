public enum AppBundle {
    /// The path up to and including its first ".app" component (case-insensitive), or nil if it has none.
    public static func outermost(containing executablePath: String) -> String? {
        for component in executablePath.split(separator: "/")
        where component.count > 4 && component.suffix(4).lowercased() == ".app" {
            return String(executablePath[..<component.endIndex])
        }
        return nil
    }
}
