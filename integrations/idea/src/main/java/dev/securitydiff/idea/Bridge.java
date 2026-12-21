package dev.securitydiff.idea;

import com.google.gson.Gson;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Only the installed binary may supply the editor's diagnostics. */
final class Bridge {
    record Finding(String id, String path, String rule, int line, String severity,
                   String title, String prompt, boolean preview, Impact impact) {
        String effect() {
            return plain(impact != null && impact.effect != null && !impact.effect.isBlank() ? impact.effect : title);
        }
        String comparison() {
            if (impact == null || impact.rows == null) return "";
            return impact.rows.stream().map(row -> plain(row.label) + " " +
                    state(row.before) + " → " + state(row.after)).collect(Collectors.joining("   "));
        }
    }
    record Impact(String effect, List<Row> rows) {}
    record Row(String label, String before, String after) {}
    record Report(int version, String id, String root, String reportPath,
                  List<Finding> findings, boolean partial) {}
    private record Selection(String id, String choice, boolean tests) {}
    private record DraftReply(boolean ok, String text) {}

    static String plain(String text) {
        return text.replace('<', '‹').replace('>', '›').replaceAll("[\\p{Cf}\\p{Cc}]", " ");
    }
    private static String state(String text) {
        return "allow".equals(text) ? "允许" : "deny".equals(text) ? "不允许" : "未知";
    }

    private static final int MAX_RESULT = 16 * 1024 * 1024;
    private static final Set<String> ENV = Set.of("HOME", "USERPROFILE", "SystemRoot", "WINDIR",
            "APPDATA", "LOCALAPPDATA", "TMP", "TEMP", "TMPDIR", "LANG", "XDG_CACHE_HOME", "SECURITY_DIFF_HOME",
            "SECURITY_DIFF_SEMGREP", "SECURITY_DIFF_TRIVY", "SECURITY_DIFF_TRIVY_CACHE",
            "SECURITY_DIFF_OPENSCA", "SECURITY_DIFF_OPENSCA_DB");
    private static final Set<String> LEVELS = Set.of("high", "medium", "low");
    private final Path plugin;
    private Path verified;

    Bridge(Path plugin) {
        this.plugin = plugin;
    }

    Path executable() throws Exception {
        if (verified != null) return verified;
        Path dir = plugin.resolve("bin");
        Path exe = dir.resolve(File.separatorChar == '\\' ? "security-diff.exe" : "security-diff");
        if (Files.isSymbolicLink(dir) || !Files.isRegularFile(exe, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Missing engine");
        String expected = Files.readString(dir.resolve("sha256")).trim();
        var digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(exe)) {
            byte[] chunk = new byte[65536];
            for (int n; (n = in.read(chunk)) > 0;) digest.update(chunk, 0, n);
        }
        if (!HexFormat.of().formatHex(digest.digest()).equals(expected)) throw new IOException("Integrity check");
        if (!Files.isExecutable(exe) && !exe.toFile().setExecutable(true, true)) throw new IOException("Permissions");
        return verified = exe;
    }

    static void filterEnvironment(Map<String, String> values, Path root) {
        String paths = values.getOrDefault("PATH", "");
        values.keySet().retainAll(ENV);
        String safe = Arrays.stream(paths.split(Pattern.quote(File.pathSeparator)))
                .map(Path::of).map(Path::normalize).filter(p -> p.isAbsolute() && !p.startsWith(root))
                .map(Path::toString).collect(Collectors.joining(File.pathSeparator));
        values.put("PATH", safe);
    }

    Report run(Path root, boolean deep) throws Exception {
        root = root.toRealPath();
        if (System.getenv("SECURITY_DIFF_HOME") != null && home().normalize().startsWith(root))
            throw new IOException("Keep the private cache outside the project");
        var command = new ArrayList<>(List.of("scan", "--root", root.toString(),
                "--format", "json", "--report", "auto"));
        if (deep) command.addAll(List.of("--engines", "semgrep,trivy,opensca"));
        return parse(invoke(root, command, null, deep ? 180 : 30), root);
    }

    /** The engine rechecks the same root, report and choices immediately before copy. */
    String draft(Report snapshot, List<Finding> items, String choice) throws Exception {
        if (items.isEmpty() || items.size() > 1000) throw new IOException("No selection");
        var selections = new ArrayList<Selection>();
        for (Finding f : items) {
            if (!snapshot.findings.contains(f) ||
                    !(f.preview ? "preview".equals(choice) || "both".equals(choice) : "fix".equals(choice)))
                throw new IOException("Unexpected choice");
            selections.add(new Selection(f.id, choice, true));
        }
        String json = new Gson().toJson(Map.of("action", "draft", "reportId", snapshot.id, "items", selections));
        String result = invoke(Path.of(snapshot.root), List.of("action", "--root", snapshot.root, "--report",
                verifiedReport(snapshot).toString()), json, 65);
        DraftReply reply = new Gson().fromJson(result, DraftReply.class);
        if (reply == null || !reply.ok || reply.text == null || reply.text.isBlank()
                || reply.text.getBytes(StandardCharsets.UTF_8).length > 32000)
            throw new IOException("File or decision changed");
        return reply.text;
    }

    private String invoke(Path root, List<String> args, String input, int timeout) throws Exception {
        Path exe = executable();
        var command = new ArrayList<>(List.of(exe.toString()));
        command.addAll(args);
        var builder = new ProcessBuilder(command).directory(exe.getParent().toFile());
        filterEnvironment(builder.environment(), root);
        builder.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process process = builder.start();
        try {
            try (var stdin = process.getOutputStream()) {
                if (input != null) stdin.write(input.getBytes(StandardCharsets.UTF_8));
            }
            var output = new FutureTask<>(() -> {
                try (InputStream in = process.getInputStream()) {
                    byte[] data = in.readNBytes(MAX_RESULT + 1);
                    if (data.length > MAX_RESULT) {
                        process.destroyForcibly();
                        throw new IOException("Oversized output");
                    }
                    return data;
                }
            });
            var reader = new Thread(output, "Security Diff result reader");
            reader.setDaemon(true);
            reader.start();
            if (!process.waitFor(timeout, TimeUnit.SECONDS) || process.exitValue() != 0)
                throw new IOException("Incomplete scan");
            return new String(output.get(2, TimeUnit.SECONDS), StandardCharsets.UTF_8);
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    static Report parse(String json, Path root) throws IOException {
        Report r = new Gson().fromJson(json, Report.class);
        if (r == null || r.version != 1 || r.id == null || r.id.isBlank() || r.findings == null ||
                r.root == null || !root.equals(Path.of(r.root).normalize()))
            throw new IOException("Unexpected response");
        for (Finding f : r.findings) {
            if (f == null || f.path == null || f.path.isBlank() || f.path.contains("\\") ||
                    f.path.contains(":") || f.path.matches("(?s).*\\p{Cc}.*") ||
                    Path.of(f.path).isAbsolute() || Arrays.asList(f.path.split("/")).contains("..") ||
                    !root.resolve(f.path).normalize().startsWith(root) || f.line < 1 ||
                    f.id == null || f.rule == null || f.title == null || f.severity == null || !LEVELS.contains(f.severity))
                throw new IOException("Unexpected diagnostic");
        }
        return r;
    }

    static Path home() {
        String configured = System.getenv("SECURITY_DIFF_HOME");
        return configured == null || configured.isBlank() ?
                Path.of(System.getProperty("user.home"), ".security-diff") : Path.of(configured);
    }

    static Path report(String file, Path home) throws IOException {
        if (file == null || !home.isAbsolute()) throw new IOException("No report");
        Path target = Path.of(file).normalize();
        if (!target.isAbsolute() || !target.startsWith(home) || !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Invalid report");
        Path rel = home.relativize(target);
        if (rel.getNameCount() != 3 || !"projects".equals(rel.getName(0).toString()) ||
                !rel.getName(1).toString().matches("[0-9a-f]{16}") || !"latest.html".equals(rel.getName(2).toString()) ||
                !target.toRealPath().equals(home.toRealPath().resolve(rel)))
            throw new IOException("Unexpected report path");
        return target;
    }

    static Path verifiedReport(Report snapshot) throws Exception {
        Path file = report(snapshot.reportPath(), home());
        byte[] key = MessageDigest.getInstance("SHA-256")
                .digest((snapshot.root() + "\0").getBytes(StandardCharsets.UTF_8));
        if (!file.getParent().getFileName().toString().equals(HexFormat.of().formatHex(key, 0, 8)))
            throw new IOException("Report belongs to a different project");
        return file;
    }

}
