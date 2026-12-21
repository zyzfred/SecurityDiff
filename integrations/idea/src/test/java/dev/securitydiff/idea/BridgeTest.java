package dev.securitydiff.idea;

import com.google.gson.Gson;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Local contract tests. They never load a user's project or change the clipboard. */
public final class BridgeTest {
    private interface Check { void run() throws Exception; }

    private static void rejected(Check check) throws Exception {
        try {
            check.run();
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Expected rejection");
    }

    public static void main(String[] args) throws Exception {
        Path scratch = Path.of(args[0]).toRealPath();
        var root = Files.createDirectory(scratch.resolve("local project"));
        var reportDir = Files.createDirectories(scratch.resolve("projects/0123456789abcdef"));
        var html = Files.writeString(reportDir.resolve("latest.html"), "Test");
        assert html.equals(Bridge.report(html.toString(), scratch));
        rejected(() -> Bridge.report(html.toString(), root));
        rejected(() -> Bridge.report("https://example.invalid/", scratch));
        if (File.separatorChar != '\\') {
            Path link = Files.createSymbolicLink(scratch.resolve("projects/ffffffffffffffff"), reportDir);
            rejected(() -> Bridge.report(link.resolve("latest.html").toString(), scratch));
        }
        var f = new Bridge.Finding("1", "src/main.ts", "SD.X", 3, "high", "test", "A\u202e\nB", false, null);
        var impact = new Bridge.Impact("非成员可下载原件", List.of(new Bridge.Row("下载", "unknown", "allow")));
        var decision = new Bridge.Finding("2", "a.json", "SD.Q", 5, "high", "choose", "omit", true, impact);
        var r = new Bridge.Report(1, "snapshot", root.toString(), html.toString(), List.of(f, f, decision), false);
        String text = new Gson().toJson(r);
        assert Bridge.parse(text, root).equals(r);
        assert "test".equals(f.effect());
        assert "非成员可下载原件".equals(decision.effect());
        assert "下载 未知 → 允许".equals(decision.comparison());
        rejected(() -> Bridge.parse(text.replace("src/main.ts", "../outside.ts"), root));
        rejected(() -> Bridge.parse(text, scratch));
        var env = new HashMap<>(Map.of("PATH", String.join(File.pathSeparator,
                ".", root.resolve("bin").toString(), scratch.toString()), "HOME", "home", "SECRET", "private"));
        Bridge.filterEnvironment(env, root);
        assert env.equals(Map.of("PATH", scratch.toString(), "HOME", "home"));
        System.out.println("IDEA bridge checks passed");
    }
}
