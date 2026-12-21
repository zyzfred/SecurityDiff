package dev.securitydiff.idea;

import java.nio.file.Files;
import java.nio.file.Path;

/** Exercise a native plugin installation with a disposable, non-Git fixture. */
public final class LiveTest {
    public static void main(String[] args) throws Exception {
        Path root = Files.createDirectory(Path.of(args[1]).resolve("工作区 with spaces"));
        Path source = root.resolve("settings.ts");
        Files.writeString(source, "export const field = process.env.NEXT_PUBLIC_ADMIN_TOKEN;\n");
        Bridge bridge = new Bridge(Path.of(args[0]));
        Bridge.Report result = bridge.run(root, false);
        assert result.findings().stream().anyMatch(f -> "SD.SECRET.002".equals(f.rule()) && f.line() == 1);
        assert bridge.draft(result, result.findings(), "fix").length() > 10;
        assert Bridge.verifiedReport(result).toFile().isFile();
        try {
            Bridge.verifiedReport(new Bridge.Report(1, result.id(), root.resolve("other").toString(),
                    result.reportPath(), result.findings(), false));
            throw new AssertionError("Cross-project report accepted");
        } catch (java.io.IOException expected) { /* expected */ }
        Files.writeString(source, "export const field = process.env.PUBLIC_TITLE;\n");
        try {
            bridge.draft(result, result.findings(), "fix");
            throw new AssertionError("Stale copy accepted");
        } catch (java.io.IOException expected) { /* expected */ }
        assert bridge.run(root, false).findings().isEmpty();
        Files.writeString(root.resolve("access.json"), "{\"preview\":[\"member\",\"link\"],\"download\":[\"member\",\"link\"]}");
        var share = bridge.run(root, false);
        var grants = share.findings().stream().filter(Bridge.Finding::preview).toList();
        assert grants.size() == 1 && grants.get(0).effect().contains("下载");
        assert bridge.draft(share, grants, "preview").contains("成员");
        assert bridge.draft(share, grants, "both").contains("测试");
        try {
            bridge.draft(share, grants, "fix");
            throw new AssertionError("Missing decision accepted");
        } catch (java.io.IOException expected) { /* expected */ }
        System.out.println("IDEA native engine and report checks passed");
    }
}
