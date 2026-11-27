import Darwin
public import Foundation

public struct ProcessResult: Sendable {
    public var status: Int32
    public var stdout: String
    public var stderr: String
}

final class DataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func set(_ d: Data) { lock.lock(); data = d; lock.unlock() }
    var value: Data { lock.lock(); defer { lock.unlock() }; return data }
}

/// Runs short system commands (`diskutil`, `hdiutil`, `mdutil`) and captures output.
public enum ProcessRunner {
    @discardableResult
    public static func run(_ executable: String, _ arguments: [String]) throws -> ProcessResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        p.standardInput = FileHandle.nullDevice
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        try p.run()
        let outBox = DataBox(), errBox = DataBox()
        let group = DispatchGroup()
        let oh = out.fileHandleForReading, eh = err.fileHandleForReading
        DispatchQueue.global().async(group: group) { outBox.set(oh.readDataToEndOfFile()) }
        DispatchQueue.global().async(group: group) { errBox.set(eh.readDataToEndOfFile()) }
        p.waitUntilExit()
        group.wait()
        return ProcessResult(
            status: p.terminationStatus,
            stdout: String(decoding: outBox.value, as: UTF8.self),
            stderr: String(decoding: errBox.value, as: UTF8.self))
    }

    /// Runs and throws on non-zero exit.
    @discardableResult
    public static func check(_ executable: String, _ arguments: [String]) throws -> ProcessResult {
        let r = try run(executable, arguments)
        guard r.status == 0 else {
            throw PadVaultError.process(([executable] + arguments).joined(separator: " "), r.status, r.stderr + r.stdout)
        }
        return r
    }
}

/// A child process whose stdout (or stdin) we stream through a pipe. Plaintext
/// only ever travels through kernel pipe buffers in RAM — never a temp file.
/// stderr is collected in memory (it may contain file names, which are secret).
public final class StreamingProcess {
    public enum Direction { case readStdout, writeStdin }

    private let process: Process
    private let pipe: Pipe
    private let stderrBox = DataBox()
    private let group = DispatchGroup()
    private let direction: Direction
    private let command: String
    private var streamClosed = false

    /// The descriptor to read from (readStdout) or write to (writeStdin).
    public var fd: Int32 {
        direction == .readStdout ? pipe.fileHandleForReading.fileDescriptor : pipe.fileHandleForWriting.fileDescriptor
    }

    public init(_ executable: String, _ arguments: [String], direction: Direction) throws {
        // Writing to a pipe whose reader exited must return EPIPE, not kill us.
        signal(SIGPIPE, SIG_IGN)
        self.direction = direction
        command = ([executable] + arguments).joined(separator: " ")
        process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        pipe = Pipe()
        let err = Pipe()
        switch direction {
        case .readStdout:
            process.standardOutput = pipe
            process.standardInput = FileHandle.nullDevice
        case .writeStdin:
            process.standardInput = pipe
            process.standardOutput = FileHandle.nullDevice
        }
        process.standardError = err
        try process.run()
        let eh = err.fileHandleForReading
        let box = stderrBox
        DispatchQueue.global().async(group: group) { box.set(eh.readDataToEndOfFile()) }
    }

    public func closeStream() {
        guard !streamClosed else { return }
        streamClosed = true
        switch direction {
        case .readStdout: try? pipe.fileHandleForReading.close()
        case .writeStdin: try? pipe.fileHandleForWriting.close()
        }
    }

    /// Closes our end of the stream, waits, and throws on non-zero exit.
    public func finish() throws {
        closeStream()
        process.waitUntilExit()
        group.wait()
        guard process.terminationStatus == 0 else {
            throw PadVaultError.process(
                command, process.terminationStatus,
                String(decoding: stderrBox.value, as: UTF8.self))
        }
    }

    /// Kills the child if it is still running (used on error paths).
    public func abort() {
        if process.isRunning { process.terminate() }
        closeStream()
        process.waitUntilExit()
        group.wait()
    }
}

/// Uncompressed tar streaming via the system `bsdtar`.
public enum Tar {
    public static let executable = "/usr/bin/tar"

    /// macOS metadata that must never end up inside a vault.
    public static let excludedNames = [
        ".DS_Store", "._*", ".Spotlight-V100", ".fseventsd", ".Trashes", ".TemporaryItems",
        ".DocumentRevisions-V100", ".metadata_never_index", ".apdisk",
    ]

    static func createArguments(directory: URL) -> [String] {
        var args = ["--no-mac-metadata"]
        for name in excludedNames { args += ["--exclude", name] }
        return args + ["-c", "-f", "-", "-C", directory.path, "."]
    }

    /// Starts `tar -c` of `directory`; read the archive from `fd`.
    public static func startCreate(directory: URL) throws -> StreamingProcess {
        try StreamingProcess(executable, createArguments(directory: directory), direction: .readStdout)
    }

    /// Starts `tar -x` into `directory`; write the archive to `fd`.
    /// bsdtar refuses absolute paths and `..` components by default.
    public static func startExtract(into directory: URL) throws -> StreamingProcess {
        try StreamingProcess(
            executable, ["-x", "-f", "-", "--no-same-owner", "-C", directory.path],
            direction: .writeStdin)
    }

    /// Counts the exact archive size without storing it.
    public static func measureArchiveSize(directory: URL, progress: ProgressHandler? = nil) throws -> UInt64 {
        let tar = try startCreate(directory: directory)
        let buf = SecureBuffer(count: OTPEngine.chunkSize)
        var total: UInt64 = 0
        do {
            while true {
                try Task.checkCancellation()
                let n = try RawIO.readFully(tar.fd, into: buf.base, count: buf.count)
                total += UInt64(n)
                progress?(ProgressUpdate(phase: "Measuring archive", completed: total, total: 0))
                if n < buf.count { break }
            }
            buf.wipe()
            try tar.finish()
        } catch {
            tar.abort()
            throw error
        }
        return total
    }
}
