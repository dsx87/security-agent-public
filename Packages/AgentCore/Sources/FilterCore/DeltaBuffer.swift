import FlowAggregation
import Synchronization

/// Delta batches held while the daemon is unreachable. When full, the oldest batch is dropped.
public final class DeltaBuffer: Sendable {
    private let capacity: Int
    private let batches: Mutex<[[FlowDelta]]> = Mutex([])

    public init(capacity: Int = 600) {
        self.capacity = capacity
    }

    public func append(_ batch: [FlowDelta]) {
        batches.withLock { batches in
            batches.append(batch)
            if batches.count > capacity { batches.removeFirst(batches.count - max(capacity, 0)) }
        }
    }

    /// Oldest first; empties the buffer.
    public func takeAll() -> [[FlowDelta]] {
        batches.withLock { batches in
            defer { batches = [] }
            return batches
        }
    }
}
