import FlowAggregation

/// Delta batches held while the daemon is unreachable. When full, the oldest batch is dropped.
public struct DeltaBuffer: Sendable {
    private let capacity: Int
    private var batches: [[FlowDelta]] = []

    public init(capacity: Int = 600) {
        self.capacity = capacity
    }

    public mutating func append(_ batch: [FlowDelta]) {
        batches.append(batch)
        if batches.count > capacity { batches.removeFirst(batches.count - max(capacity, 0)) }
    }

    /// Oldest first; empties the buffer.
    public mutating func takeAll() -> [[FlowDelta]] {
        defer { batches = [] }
        return batches
    }
}
