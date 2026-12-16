import Foundation

/// Physically consistent regional GPS anchor and WMM2025 geomagnetic vector (in Android sensor frame:
/// +X East, +Y North, +Z Up, resting at a natural slight desk yaw angle) keyed by ISO 3166-1 alpha-2 country code.
public struct RegionTelemetry: Sendable, Equatable {
    public let latitude: Double
    public let longitude: Double
    public let altitudeMeters: Double
    /// Earth geomagnetic vector `(Bx, By, Bz)` in microtesla (µT) in Android screen-up frame.
    public let magneticFieldMicroTesla: [Double]

    public init(
        latitude: Double,
        longitude: Double,
        altitudeMeters: Double,
        magneticFieldMicroTesla: [Double]
    ) {
        self.latitude = latitude
        self.longitude = longitude
        self.altitudeMeters = altitudeMeters
        self.magneticFieldMicroTesla = magneticFieldMicroTesla
    }

    public static func forCountryISO(_ countryISO: String) -> RegionTelemetry {
        switch countryISO.lowercased() {
        case "vn":
            // Ho Chi Minh City (10.78°N, 106.70°E): WMM2025 F≈41.7 µT, I≈+6.4° (H≈41.4 µT, Z≈-4.65 µT)
            return RegionTelemetry(
                latitude: 10.776889,
                longitude: 106.700806,
                altitudeMeters: 11.4,
                magneticFieldMicroTesla: [-15.45, 38.40, -4.65]
            )
        case "jp":
            // Tokyo (35.69°N, 139.69°E): WMM2025 F≈46.5 µT, I≈+49.5° (H≈30.2 µT, Z≈-35.4 µT)
            return RegionTelemetry(
                latitude: 35.689487,
                longitude: 139.691711,
                altitudeMeters: 42.0,
                magneticFieldMicroTesla: [-11.25, 28.05, -35.40]
            )
        case "kr":
            // Seoul (37.57°N, 126.98°E): WMM2025 F≈50.1 µT, I≈+54.0° (H≈29.5 µT, Z≈-40.5 µT)
            return RegionTelemetry(
                latitude: 37.566536,
                longitude: 126.977966,
                altitudeMeters: 38.0,
                magneticFieldMicroTesla: [-10.95, 27.30, -40.50]
            )
        case "cn":
            // Shanghai (31.23°N, 121.47°E): WMM2025 F≈49.2 µT, I≈+46.5° (H≈33.9 µT, Z≈-35.7 µT)
            return RegionTelemetry(
                latitude: 31.230416,
                longitude: 121.473701,
                altitudeMeters: 12.0,
                magneticFieldMicroTesla: [-12.60, 31.50, -35.70]
            )
        case "sg":
            // Singapore (1.35°N, 103.82°E): WMM2025 F≈41.2 µT, I≈-16.2° (H≈39.6 µT, Z≈+11.5 µT)
            return RegionTelemetry(
                latitude: 1.352083,
                longitude: 103.819839,
                altitudeMeters: 15.0,
                magneticFieldMicroTesla: [-14.70, 36.75, 11.55]
            )
        case "th":
            // Bangkok (13.76°N, 100.50°E): WMM2025 F≈42.7 µT, I≈+13.4° (H≈41.5 µT, Z≈-9.9 µT)
            return RegionTelemetry(
                latitude: 13.756331,
                longitude: 100.501762,
                altitudeMeters: 7.0,
                magneticFieldMicroTesla: [-15.45, 38.55, -9.90]
            )
        case "id":
            // Jakarta (6.21°S, 106.85°E): WMM2025 F≈44.3 µT, I≈-32.5° (H≈37.4 µT, Z≈+23.8 µT)
            return RegionTelemetry(
                latitude: -6.208763,
                longitude: 106.845599,
                altitudeMeters: 9.0,
                magneticFieldMicroTesla: [-13.95, 34.65, 23.85]
            )
        case "gb":
            // London (51.51°N, -0.13°E): WMM2025 F≈49.1 µT, I≈+66.6° (H≈19.5 µT, Z≈-45.1 µT)
            return RegionTelemetry(
                latitude: 51.507218,
                longitude: -0.127586,
                altitudeMeters: 24.0,
                magneticFieldMicroTesla: [-7.20, 18.15, -45.15]
            )
        case "de":
            // Berlin (52.52°N, 13.40°E): WMM2025 F≈49.8 µT, I≈+67.8° (H≈18.8 µT, Z≈-46.1 µT)
            return RegionTelemetry(
                latitude: 52.520008,
                longitude: 13.404954,
                altitudeMeters: 34.0,
                magneticFieldMicroTesla: [-7.05, 17.40, -46.05]
            )
        case "fr":
            // Paris (48.86°N, 2.35°E): WMM2025 F≈48.2 µT, I≈+64.5° (H≈20.8 µT, Z≈-43.5 µT)
            return RegionTelemetry(
                latitude: 48.856613,
                longitude: 2.352222,
                altitudeMeters: 35.0,
                magneticFieldMicroTesla: [-7.65, 19.35, -43.50]
            )
        default:
            // New York, US (40.71°N, -74.01°E): WMM2025 F≈51.4 µT, I≈+66.8° (H≈20.2 µT, Z≈-47.2 µT)
            return RegionTelemetry(
                latitude: 40.712776,
                longitude: -74.005974,
                altitudeMeters: 18.0,
                magneticFieldMicroTesla: [-7.50, 18.75, -47.25]
            )
        }
    }
}
