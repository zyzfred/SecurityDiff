"""Build a self-contained VSIX for the platform of the compiled engine."""
import base64
import hashlib
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape
from zipfile import ZipFile

BASE = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE.parent))
from editor_package import Engine, ROOT, entry, parser


def panel():
    render = ROOT / "internal/render"
    template = (render / "view.html").read_text(encoding="utf8")
    css = (render / "style.css").read_text(encoding="utf8")
    bridge = (BASE / "scripts/panel-bridge.js").read_text(encoding="utf8")
    script = bridge + "\n" + (render / "view.js").read_text(encoding="utf8")
    def digest(s):
        return base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()
    html = template.replace("@CSSHASH@", digest(css)).replace("@JSHASH@", digest(script))
    return html.replace("@SCRIPT@", script).replace("@STYLE@", css)


def build(args):
    binary = Engine(args.binary)
    info = json.loads((BASE / "package.json").read_text(encoding="utf8"))
    args.out.mkdir(parents=True, exist_ok=True)
    dest = args.out / f"security-diff-vscode-{binary.target}.vsix"
    with ZipFile(dest, "w") as archive:
        for name in ("package.json", "README.md", "extension.js", "runtime.js", "webview.js", "presentation.js"):
            entry(archive, "extension/" + name, (BASE / name).read_bytes())
        entry(archive, "extension/panel.html", panel())
        entry(archive, "extension/" + info["icon"], (ROOT / "docs/assets/mark.png").read_bytes())
        binary.add(archive, "extension")
        entry(archive, "[Content_Types].xml", f"""<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="json" ContentType="application/json" />
  <Default Extension="png" ContentType="image/png" />
  <Default Extension="js" ContentType="application/javascript" />
  <Default Extension="html" ContentType="text/html" />
  <Default Extension="md" ContentType="text/markdown" />
  <Default Extension="txt" ContentType="text/plain" />
  <Default Extension="vsixmanifest" ContentType="text/xml" />
  <Override PartName="/extension/bin/{binary.filename}" ContentType="application/octet-stream" />
  <Override PartName="/extension/bin/sha256" ContentType="text/plain" />
</Types>""")
        entry(archive, "extension.vsixmanifest", f"""<?xml version="1.0" encoding="UTF-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="zh-CN" Id="{info["name"]}" Publisher="{info["publisher"]}" Version="{info["version"]}" TargetPlatform="{binary.target}"/>
    <DisplayName>{escape(info["displayName"])}</DisplayName>
    <Description xml:space="preserve">{escape(info["description"])}</Description>
    <Tags>{",".join(info["keywords"])}</Tags>
    <Categories>{",".join(info["categories"])}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{info["engines"]["vscode"]}"/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace"/>
      <Property Id="Microsoft.VisualStudio.Code.ExecutesCode" Value="true"/>
    </Properties>
    <License>extension/LICENSE.txt</License>
    <Icon>extension/{info["icon"]}</Icon>
  </Metadata>
  <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
  <Dependencies/>
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/{info["icon"]}" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE.txt" Addressable="true"/>
  </Assets>
</PackageManifest>""")
    print(dest)


if __name__ == "__main__":
    build(parser("VS Code/Cursor").parse_args())
