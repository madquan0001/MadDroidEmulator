import Foundation
import MadDroidDomain

public struct SynthesizedOEMAudioItem: Sendable {
    public let filename: String
    public let fileURL: URL
}

public struct SynthesizedOEMAudioSet: Sendable {
    public let ringtoneFilename: String
    public let ringtoneFileURL: URL
    public let notificationFilename: String
    public let notificationFileURL: URL
    public let alarmFilename: String
    public let alarmFileURL: URL
    public let extraRingtones: [SynthesizedOEMAudioItem]
    public let extraNotifications: [SynthesizedOEMAudioItem]
    public let extraAlarms: [SynthesizedOEMAudioItem]
}

/// Generates genuine, unique Ogg Vorbis `.ogg` audio files with authentic OEM Vorbis tags
/// via `ffmpeg`, eliminating byte-identical AOSP ringtone copies.
public struct OEMAudioAssetSynthesizer: Sendable {
    private let ffmpegExecutable: URL
    private let executor: ProcessExecuting

    public init(ffmpegExecutable: URL, executor: ProcessExecuting) {
        self.ffmpegExecutable = ffmpegExecutable
        self.executor = executor
    }

    public func synthesizeAudioSet(
        for profile: DeviceProfile,
        into directoryURL: URL
    ) async throws -> SynthesizedOEMAudioSet {
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)

        let mfr = profile.manufacturer
        let artist = profile.build.brand.capitalized
        let ringtoneURL = directoryURL.appendingPathComponent(mfr.defaultRingtoneFilename)
        let notifURL = directoryURL.appendingPathComponent(mfr.defaultNotificationFilename)
        let alarmURL = directoryURL.appendingPathComponent(mfr.defaultAlarmFilename)

        // Deterministic harmonic profile shift so each manufacturer has distinct timbre & SHA-256
        let baseShiftHz = manufacturerPitchShiftHz(for: mfr)

        // 1. Ringtone: 18.0s rich multi-phrase harmonic chord progression (~240 KB stereo Vorbis)
        let r1 = 523.25 + baseShiftHz
        let r2 = 659.25 + baseShiftHz
        let r3 = 783.99 + baseShiftHz
        let r4 = 987.77 + baseShiftHz
        let ringExpr =
            "0.24*sin(2*PI*\(r1)*t)*exp(-0.45*mod(t,2.25))" +
            "+0.20*sin(2*PI*\(r2)*t)*exp(-0.55*mod(t+0.45,2.25))" +
            "+0.16*sin(2*PI*\(r3)*t)*exp(-0.60*mod(t+0.90,2.25))" +
            "+0.12*sin(2*PI*\(r4)*t)*exp(-0.70*mod(t+1.35,2.25))"
        try await encodeVorbisOgg(
            aevalsrcExpr: ringExpr,
            durationSeconds: 32.0,
            title: cleanTitle(from: mfr.defaultRingtoneFilename),
            artist: artist,
            album: "\(artist) Ringtones",
            outputURL: ringtoneURL
        )

        // 2. Notification: 1.40s crisp two-note chime
        let n1 = 880.0 + baseShiftHz
        let n2 = 1318.5 + baseShiftHz
        let notifExpr =
            "0.32*sin(2*PI*\(n1)*t)*exp(-3.8*t)" +
            "+0.28*sin(2*PI*\(n2)*max(0,t-0.18))*exp(-3.4*max(0,t-0.18))*gte(t,0.18)"
        try await encodeVorbisOgg(
            aevalsrcExpr: notifExpr,
            durationSeconds: 1.40,
            title: cleanTitle(from: mfr.defaultNotificationFilename),
            artist: artist,
            album: "\(artist) Notifications",
            outputURL: notifURL
        )

        // 3. Alarm: 6.0s gentle rising arpeggio pulse
        let a1 = 440.0 + baseShiftHz
        let a2 = 554.37 + baseShiftHz
        let a3 = 659.25 + baseShiftHz
        let alarmExpr =
            "0.26*sin(2*PI*\(a1)*t)*exp(-1.1*mod(t,1.5))" +
            "+0.22*sin(2*PI*\(a2)*t)*exp(-1.2*mod(t+0.35,1.5))" +
            "+0.20*sin(2*PI*\(a3)*t)*exp(-1.3*mod(t+0.70,1.5))"
        try await encodeVorbisOgg(
            aevalsrcExpr: alarmExpr,
            durationSeconds: 6.0,
            title: cleanTitle(from: mfr.defaultAlarmFilename),
            artist: artist,
            album: "\(artist) Alarms",
            outputURL: alarmURL
        )

        var extraRingtones: [SynthesizedOEMAudioItem] = []
        for (idx, name) in extraRingtoneFilenames(for: mfr).enumerated() {
            let outURL = directoryURL.appendingPathComponent(name)
            let shift = baseShiftHz + Double(idx + 1) * 41.0
            let expr =
                "0.22*sin(2*PI*\(440.0 + shift)*t)*exp(-0.55*mod(t,1.8))" +
                "+0.18*sin(2*PI*\(554.37 + shift)*t)*exp(-0.65*mod(t+0.35,1.8))" +
                "+0.14*sin(2*PI*\(659.25 + shift)*t)*exp(-0.75*mod(t+0.70,1.8))"
            try await encodeVorbisOgg(
                aevalsrcExpr: expr,
                durationSeconds: 12.0 + Double(idx) * 2.5,
                title: cleanTitle(from: name),
                artist: artist,
                album: "\(artist) Ringtones",
                outputURL: outURL
            )
            extraRingtones.append(SynthesizedOEMAudioItem(filename: name, fileURL: outURL))
        }

        var extraNotifications: [SynthesizedOEMAudioItem] = []
        for (idx, name) in extraNotificationFilenames(for: mfr).enumerated() {
            let outURL = directoryURL.appendingPathComponent(name)
            let shift = baseShiftHz + Double(idx + 1) * 63.0
            let expr =
                "0.30*sin(2*PI*\(784.0 + shift)*t)*exp(-4.2*t)" +
                "+0.24*sin(2*PI*\(1174.66 + shift)*max(0,t-0.14))*exp(-3.8*max(0,t-0.14))*gte(t,0.14)"
            try await encodeVorbisOgg(
                aevalsrcExpr: expr,
                durationSeconds: 1.15 + Double(idx) * 0.15,
                title: cleanTitle(from: name),
                artist: artist,
                album: "\(artist) Notifications",
                outputURL: outURL
            )
            extraNotifications.append(SynthesizedOEMAudioItem(filename: name, fileURL: outURL))
        }

        var extraAlarms: [SynthesizedOEMAudioItem] = []
        for (idx, name) in extraAlarmFilenames(for: mfr).enumerated() {
            let outURL = directoryURL.appendingPathComponent(name)
            let shift = baseShiftHz + Double(idx + 1) * 33.0
            let expr =
                "0.25*sin(2*PI*\(392.0 + shift)*t)*exp(-1.0*mod(t,1.4))" +
                "+0.20*sin(2*PI*\(493.88 + shift)*t)*exp(-1.1*mod(t+0.30,1.4))"
            try await encodeVorbisOgg(
                aevalsrcExpr: expr,
                durationSeconds: 5.0 + Double(idx) * 1.2,
                title: cleanTitle(from: name),
                artist: artist,
                album: "\(artist) Alarms",
                outputURL: outURL
            )
            extraAlarms.append(SynthesizedOEMAudioItem(filename: name, fileURL: outURL))
        }

        return SynthesizedOEMAudioSet(
            ringtoneFilename: mfr.defaultRingtoneFilename,
            ringtoneFileURL: ringtoneURL,
            notificationFilename: mfr.defaultNotificationFilename,
            notificationFileURL: notifURL,
            alarmFilename: mfr.defaultAlarmFilename,
            alarmFileURL: alarmURL,
            extraRingtones: extraRingtones,
            extraNotifications: extraNotifications,
            extraAlarms: extraAlarms
        )
    }

    private func extraRingtoneFilenames(for manufacturer: DeviceManufacturer) -> [String] {
        switch manufacturer {
        case .samsung:
            return ["Galaxy_Bells.ogg", "Morning_Flower.ogg", "Basic_Bell.ogg", "Sparkling_Melody.ogg"]
        case .xiaomi:
            return ["Mi_Electronic.ogg", "Mi_Jazz.ogg", "Mi_Guitar.ogg", "Mi_Marimba.ogg"]
        case .google:
            return ["Copycat.ogg", "Fresh_Start.ogg", "Lollipop.ogg", "Zen_Too.ogg"]
        case .sony:
            return ["Air.ogg", "Xperia_Ambient.ogg", "Horizon.ogg", "Shimmer.ogg"]
        case .onePlus, .oppo:
            return ["Calm_Breeze.ogg", "Harp_Chime.ogg", "Solstice.ogg", "Crystal_Wave.ogg"]
        case .huawei:
            return ["Dream_It_Possible.ogg", "Forest_Day.ogg", "Harp_Strings.ogg", "Sunrise_Echo.ogg"]
        }
    }

    private func extraNotificationFilenames(for manufacturer: DeviceManufacturer) -> [String] {
        switch manufacturer {
        case .samsung:
            return ["Whistle.ogg", "Skyline.ogg", "S_Dew_Drops.ogg"]
        case .xiaomi:
            return ["Crystal.ogg", "Waterdrop.ogg", "Flick.ogg"]
        case .google:
            return ["Chord.ogg", "Eureka.ogg", "Pluck.ogg"]
        case .sony:
            return ["Chime.ogg", "Bell.ogg", "Drop.ogg"]
        case .onePlus, .oppo:
            return ["Bubble.ogg", "Ding.ogg", "Tinkle.ogg"]
        case .huawei:
            return ["Leaf.ogg", "Whisper.ogg", "Echo.ogg"]
        }
    }

    private func extraAlarmFilenames(for manufacturer: DeviceManufacturer) -> [String] {
        switch manufacturer {
        case .samsung:
            return ["Morning_Glory.ogg", "Warm_Breeze.ogg"]
        case .xiaomi:
            return ["Daybreak.ogg", "Fireflies.ogg"]
        case .google:
            return ["Gentle_Breeze.ogg", "Sunbeam.ogg"]
        case .sony:
            return ["Dawn.ogg", "Early_Bird.ogg"]
        case .onePlus, .oppo:
            return ["Daylight.ogg", "Morning_Dew.ogg"]
        case .huawei:
            return ["First_Light.ogg", "Meadow.ogg"]
        }
    }

    private func encodeVorbisOgg(
        aevalsrcExpr: String,
        durationSeconds: Double,
        title: String,
        artist: String,
        album: String,
        outputURL: URL
    ) async throws {
        let filter = "aevalsrc='\(aevalsrcExpr)':s=48000:d=\(String(format: "%.2f", durationSeconds))"
        let args = [
            "-nostdin",
            "-y",
            "-v", "error",
            "-f", "lavfi",
            "-i", filter,
            "-af", "afade=t=in:st=0:d=0.04,afade=t=out:st=\(String(format: "%.2f", max(0.2, durationSeconds - 0.18))):d=0.16",
            "-ac", "2",
            "-c:a", "vorbis",
            "-strict", "-2",
            "-b:a", "192k",
            "-metadata:s:a:0", "title=\(title)",
            "-metadata:s:a:0", "artist=\(artist)",
            "-metadata:s:a:0", "album=\(album)",
            outputURL.path
        ]
        let result = try await executor.run(
            executableURL: ffmpegExecutable,
            arguments: args,
            environment: [:],
            workingDirectory: nil
        )
        guard result.exitCode == 0 else {
            throw MadDroidError.processExecutionFailed(
                executable: ffmpegExecutable.path,
                arguments: args,
                exitCode: result.exitCode,
                stderr: result.stderr
            )
        }
        try rewriteOggVorbisCommentVendor(
            at: outputURL,
            title: title,
            artist: artist,
            album: album
        )
    }

    /// Rewrites the RFC 3533 Ogg Vorbis Comment packet vendor string from FFmpeg's `Lavf*`/`Lavc*`
    /// to standard Xiph libVorbis (`Xiph.Org libVorbis I 20200704 (Reducing Environment)`),
    /// preserving the Vorbis setup header and recomputing exact RFC 3533 Ogg page CRC32.
    private func rewriteOggVorbisCommentVendor(
        at oggURL: URL,
        title: String,
        artist: String,
        album: String
    ) throws {
        var oggData = try Data(contentsOf: oggURL)
        let vorbisCommentMagic = Data([0x03, 0x76, 0x6F, 0x72, 0x62, 0x69, 0x73])
        var cursor = 0

        while cursor + 27 <= oggData.count {
            guard oggData[cursor] == 0x4F,
                  oggData[cursor + 1] == 0x67,
                  oggData[cursor + 2] == 0x67,
                  oggData[cursor + 3] == 0x53 else {
                break
            }
            let numSegments = Int(oggData[cursor + 26])
            let segTableStart = cursor + 27
            let bodyStart = segTableStart + numSegments
            guard bodyStart <= oggData.count else { break }

            var bodyLen = 0
            for i in 0..<numSegments {
                bodyLen += Int(oggData[segTableStart + i])
            }
            let pageEnd = bodyStart + bodyLen
            guard pageEnd <= oggData.count else { break }

            if bodyLen >= vorbisCommentMagic.count &&
               oggData.subdata(in: bodyStart..<(bodyStart + vorbisCommentMagic.count)) == vorbisCommentMagic {
                // Separate packet 0 (Vorbis Comment) from packet 1+ (Vorbis Setup) via segment lacing table
                var pkt0Len = 0
                var pkt0SegCount = 0
                for i in 0..<numSegments {
                    let seg = Int(oggData[segTableStart + i])
                    pkt0Len += seg
                    pkt0SegCount += 1
                    if seg < 255 {
                        break
                    }
                }
                let remainingSegments = oggData.subdata(in: (segTableStart + pkt0SegCount)..<bodyStart)
                let remainingBody = oggData.subdata(in: (bodyStart + pkt0Len)..<pageEnd)

                var newPkt0 = Data()
                newPkt0.append(vorbisCommentMagic)
                let vendorStr = "Xiph.Org libVorbis I 20200704 (Reducing Environment)"
                appendLengthPrefixedUTF8(vendorStr, to: &newPkt0)
                let comments = [
                    "TITLE=\(title)",
                    "ARTIST=\(artist)",
                    "ALBUM=\(album)"
                ]
                appendUInt32LE(UInt32(comments.count), to: &newPkt0)
                for comment in comments {
                    appendLengthPrefixedUTF8(comment, to: &newPkt0)
                }
                newPkt0.append(0x01)

                var newPkt0Segs = Data()
                var rem = newPkt0.count
                while rem >= 255 {
                    newPkt0Segs.append(255)
                    rem -= 255
                }
                newPkt0Segs.append(UInt8(rem))

                let combinedSegs = newPkt0Segs + remainingSegments
                guard combinedSegs.count <= 255 else {
                    return
                }

                var rebuiltPage = Data()
                rebuiltPage.append(oggData.subdata(in: cursor..<(cursor + 22)))
                rebuiltPage.append(Data(repeating: 0, count: 4))
                rebuiltPage.append(UInt8(combinedSegs.count))
                rebuiltPage.append(combinedSegs)
                rebuiltPage.append(newPkt0)
                rebuiltPage.append(remainingBody)

                let crc = oggCRC32(rebuiltPage)
                rebuiltPage[22] = UInt8(crc & 0xFF)
                rebuiltPage[23] = UInt8((crc >> 8) & 0xFF)
                rebuiltPage[24] = UInt8((crc >> 16) & 0xFF)
                rebuiltPage[25] = UInt8((crc >> 24) & 0xFF)

                oggData.replaceSubrange(cursor..<pageEnd, with: rebuiltPage)
                try oggData.write(to: oggURL, options: .atomic)
                return
            }

            cursor = pageEnd
        }
    }

    private func appendUInt32LE(_ value: UInt32, to data: inout Data) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }

    private func appendLengthPrefixedUTF8(_ string: String, to data: inout Data) {
        let bytes = Data(string.utf8)
        appendUInt32LE(UInt32(bytes.count), to: &data)
        data.append(bytes)
    }

    /// Exact RFC 3533 Ogg CRC32 (generator polynomial 0x04C11DB7, MSB-first, direct, no reflection/XOR).
    private func oggCRC32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0
        for byte in data {
            crc ^= UInt32(byte) << 24
            for _ in 0..<8 {
                if (crc & 0x8000_0000) != 0 {
                    crc = (crc << 1) ^ 0x04C1_1DB7
                } else {
                    crc <<= 1
                }
            }
        }
        return crc
    }

    private func cleanTitle(from filename: String) -> String {
        let stem = filename.hasSuffix(".ogg") ? String(filename.dropLast(4)) : filename
        return stem.replacingOccurrences(of: "_", with: " ")
    }

    private func manufacturerPitchShiftHz(for manufacturer: DeviceManufacturer) -> Double {
        switch manufacturer {
        case .samsung: return 0.0
        case .xiaomi: return 18.5
        case .google: return -14.0
        case .sony: return 29.0
        case .onePlus: return -22.5
        case .oppo: return 11.0
        case .huawei: return 36.0
        }
    }
}
