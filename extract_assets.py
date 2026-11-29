#!/usr/bin/env python3
# Trích xuất các asset JS nhúng trong server.js sang thư mục assets/ để Rust include_str!.
# Chạy: python3 tools/extract_assets.py [đường_dẫn_server.js]
import base64, re, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(
    "/home/user/.dola/agent_mode/workspace/.sessions/38418543744931601/attachments/server.js")
OUT = ROOT / "assets"
OUT.mkdir(parents=True, exist_ok=True)

text = SRC.read_text(encoding="utf-8")

def save(name, content):
    p = OUT / name
    p.write_text(content, encoding="utf-8")
    print(f"{name:32s} {len(content):8d} bytes")

# 1) PAYLOAD_MODULE_SRC (dòng 278, template literal 1 dòng)
m = re.search(r"const PAYLOAD_MODULE_SRC\s*=\s*`(.*?)`;\s*\n", text, re.S)
assert m, "PAYLOAD_MODULE_SRC not found"
save("payload.module.js", m.group(1))

# 2) CONNECTOR_MODULE_EMBEDDED_B64 (dòng 285, chuỗi b64 1 dòng)
m = re.search(r"const CONNECTOR_MODULE_EMBEDDED_B64\s*=\s*'([A-Za-z0-9+/=]+)';", text)
assert m, "CONNECTOR_MODULE_EMBEDDED_B64 not found"
conn = base64.b64decode(m.group(1)).decode("utf-8", "replace")
save("connector.module.js", conn)

# 3) REVOKE_STUB_SRC (784-798)
m = re.search(r"const REVOKE_STUB_SRC\s*=\s*`(.*?)`;\s*\n", text, re.S)
assert m, "REVOKE_STUB_SRC not found"
save("revoke_stub.js", m.group(1))

# 4) GM_LEAK_SANITIZER (747, chuỗi đơn)
m = re.search(r"const GM_LEAK_SANITIZER\s*=\s*'(.*?)';\s*\n", text, re.S)
assert m, "GM_LEAK_SANITIZER not found"
save("gm_leak_sanitizer.js", m.group(1).encode().decode("unicode_escape"))

# 5) IOS_BRIDGE_SHIM (748-766)
m = re.search(r"const IOS_BRIDGE_SHIM\s*=\s*`(.*?)`;\s*\n", text, re.S)
assert m, "IOS_BRIDGE_SHIM not found"
save("ios_bridge_shim.js", m.group(1))

# 6) SAFE_MAINTENANCE_SRC (333)
m = re.search(r"const SAFE_MAINTENANCE_SRC\s*=\s*'(.*?)';\s*\n", text, re.S)
assert m, "SAFE_MAINTENANCE_SRC not found"
save("maintenance.js", m.group(1).encode().decode("unicode_escape"))

# 7) Loader user.js template (buildLoaderSrc, dòng 802-803): thay 3 biểu thức ${...} bằng placeholder
m = re.search(r"const loaderSrc\s*=\s*`(.*?)`;\s*\n", text, re.S)
assert m, "loaderSrc not found"
loader = m.group(1)
loader = loader.replace("${JSON.stringify(origin)}", "__ORIGIN__")
loader = loader.replace("${JSON.stringify(AP)}", "__APREFIX__")
loader = loader.replace("${JSON.stringify(BOOTSTRAP_PUBLIC_KEY)}", "__BOOTKEY__")
# JS template literal runtime da chuyen \n thanh ky tu dong moi; file tho dang \n tho -> decode
loader = loader.replace("\\n", "\n").replace("\\t", "\t")
save("loader.template.js", loader)

# 8) KV-payload template (buildKvPayloadSrc, 811-815): thay ${connB64}
m = re.search(r"return\s*`\\n;\(function\(\)\{(.*?)\}\)\(\);\s*`;", text, re.S)
# fallback: lấy nguyên khối từ "var __b64" đến trước "`;"
m2 = re.search(r"function buildKvPayloadSrc\(req\)\s*\{.*?var __b64 = \"\$\{connB64\}\";(.*?)`;\s*\n\}", text, re.S)
if m2:
    block = m2.group(0)
    # trích phần template literal
    tm = re.search(r"return `(.*?)`;", block, re.S)
    kv = tm.group(1)
    kv = kv.replace('${connB64}', "__CONN_B64__")
    kv = kv.replace("\\n", "\n").replace("\\t", "\t")
    save("kv_payload.template.js", kv)
else:
    print("WARN: kv_payload.template.js skipped")

print("done.")
