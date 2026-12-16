public struct KeymapBinding: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let action: KeymapActionKind
    public let keyCodes: [UInt16]
    public let anchor: NormalizedPoint
    public let radius: Double
    public let sensitivityX: Double
    public let sensitivityY: Double

    public init(
        id: String,
        action: KeymapActionKind,
        keyCodes: [UInt16],
        anchor: NormalizedPoint,
        radius: Double,
        sensitivityX: Double,
        sensitivityY: Double
    ) {
        self.id = id
        self.action = action
        self.keyCodes = keyCodes
        self.anchor = anchor
        self.radius = radius
        self.sensitivityX = sensitivityX
        self.sensitivityY = sensitivityY
    }
}

public struct KeymapProfile: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let name: String
    public let bindings: [KeymapBinding]

    public init(id: String, name: String, bindings: [KeymapBinding]) {
        self.id = id
        self.name = name
        self.bindings = bindings
    }
}

public struct RecordedStep: Codable, Sendable, Equatable, Hashable {
    public let delayMilliseconds: Int
    public let start: NormalizedPoint
    public let end: NormalizedPoint
    public let durationMilliseconds: Int

    public init(
        delayMilliseconds: Int,
        start: NormalizedPoint,
        end: NormalizedPoint,
        durationMilliseconds: Int
    ) {
        self.delayMilliseconds = delayMilliseconds
        self.start = start
        self.end = end
        self.durationMilliseconds = durationMilliseconds
    }
}
