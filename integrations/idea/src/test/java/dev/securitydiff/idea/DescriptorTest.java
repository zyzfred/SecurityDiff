package dev.securitydiff.idea;

import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.startup.ProjectActivity;
import com.intellij.openapi.wm.StatusBarWidgetFactory;
import java.lang.reflect.Modifier;
import java.util.HashSet;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;

/** Resolve the packaged XML against JetBrains API classes without opening an IDE. */
public final class DescriptorTest {
    static Class<?> resolve(String name, Class<?> contract) throws Exception {
        var cls = Class.forName(name, false, DescriptorTest.class.getClassLoader());
        assert Modifier.isPublic(cls.getModifiers());
        assert contract.isAssignableFrom(cls);
        assert cls.getConstructor().getParameterCount() == 0;
        cls.getDeclaredMethods(); // Link against the SDK, including callback signatures.
        return cls;
    }
    public static void main(String[] args) throws Exception {
        try (var file = DescriptorTest.class.getResourceAsStream("/META-INF/plugin.xml")) {
            var parser = DocumentBuilderFactory.newInstance();
            parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            var xml = parser.newDocumentBuilder().parse(file);
            var start = (Element) xml.getElementsByTagName("postStartupActivity").item(0);
            resolve(start.getAttribute("implementation"), ProjectActivity.class);
            var indicator = (Element) xml.getElementsByTagName("statusBarWidgetFactory").item(0);
            resolve(indicator.getAttribute("implementation"), StatusBarWidgetFactory.class);
            assert indicator.getAttribute("id").equals(new ChangeStatus().getId());
            var commands = xml.getElementsByTagName("action");
            var ids = new HashSet<String>();
            for (int i = 0; i < commands.getLength(); i++) {
                var node = (Element) commands.item(i);
                assert ids.add(node.getAttribute("id"));
                resolve(node.getAttribute("class"), AnAction.class);
            }
            assert ids.size() == 5;
            assert Modifier.isFinal(ReviewService.class.getModifiers());
            ReviewService.class.getDeclaredMethods();
        }
        System.out.println("IDEA packaged startup, service, status widget and five action bindings linked");
    }
}
