#!/usr/bin/env python3
import argparse
import difflib
import hashlib
import tarfile
import urllib.request
from pathlib import Path


MAX_HOSTNAMES = 8
HIBOY_FILES = {
    "init.sh": (
        "opt-script",
        "script/init.sh",
        "80624f8eed213f512366de101bb3542d0b1746aff0c78d342350824db6d1a552",
    ),
    "Sh45_wx_send.sh": (
        "opt-script",
        "script/Sh45_wx_send.sh",
        "342a907452e3cd3561f281e2616b4bcd8730a810224f5a1f7f56f607cdb49fc6",
    ),
    "Advanced_Extensions_wxsend.asp": (
        "opt-file",
        "Advanced_Extensions_wxsendasp",
        "93c1ceb2117341e67c341d05fe59c1a0e24594f31bb7029a95f957bc9feea5e4",
    ),
}


def replace_once(path: Path, old: str, new: str) -> None:
    content = path.read_text(encoding="utf-8")
    count = content.count(old)
    if count != 1:
        raise RuntimeError(f"{path}: expected one anchor, found {count}")
    path.write_text(content.replace(old, new), encoding="utf-8")


def add_nvram_fields(root: Path) -> None:
    services = root / "trunk/user/rc/services_ex.c"
    defaults = root / "trunk/user/shared/defaults.c"
    variables = root / "trunk/user/httpd/variables.c"

    replace_once(
        services,
        "char *ddns1_hname[3], *ddns1_user, *ddns1_pass, *ddns1_svr, *ddns1_url;",
        f"char *ddns1_hname[{MAX_HOSTNAMES}], *ddns1_user, *ddns1_pass, *ddns1_svr, *ddns1_url;",
    )
    replace_once(
        services,
        '\tddns1_hname[0] = nvram_safe_get("ddns_hostname_x");\n'
        '\tddns1_hname[1] = nvram_safe_get("ddns_hostname2_x");\n'
        '\tddns1_hname[2] = nvram_safe_get("ddns_hostname3_x");',
        '\tddns1_hname[0] = nvram_safe_get("ddns_hostname_x");\n'
        + "\n".join(
            f'\tddns1_hname[{index - 1}] = nvram_safe_get("ddns_hostname{index}_x");'
            for index in range(2, MAX_HOSTNAMES + 1)
        ),
    )
    replace_once(
        services,
        '\t\tfprintf(fp, "  hostname = { \\"%s\\" }\\n", ddns1_hname[0]);\n'
        '\t\tif (strlen(ddns1_hname[1]) > 2)\n'
        '\t\t\tfprintf(fp, "  hostname += { \\"%s\\" }\\n", ddns1_hname[1]);\n'
        '\t\tif (strlen(ddns1_hname[2]) > 2)\n'
        '\t\t\tfprintf(fp, "  hostname += { \\"%s\\" }\\n", ddns1_hname[2]);',
        '\t\tfprintf(fp, "  hostname = { \\"%s\\" }\\n", ddns1_hname[0]);\n'
        f'\t\tfor (int i = 1; i < {MAX_HOSTNAMES}; i++) {{\n'
        '\t\t\tif (strlen(ddns1_hname[i]) > 2)\n'
        '\t\t\t\tfprintf(fp, "  hostname += { \\"%s\\" }\\n", ddns1_hname[i]);\n'
        '\t\t}',
    )

    extra_defaults = "\n".join(
        f'\t{{ "ddns_hostname{index}_x", "" }},' for index in range(4, MAX_HOSTNAMES + 1)
    )
    replace_once(
        defaults,
        '\t{ "ddns_hostname3_x", "" },',
        '\t{ "ddns_hostname3_x", "" },\n' + extra_defaults,
    )

    extra_variables = "\n".join(
        f'\t\t\t{{"ddns_hostname{index}_x", "", NULL, EVM_RESTART_DDNS}},'
        for index in range(4, MAX_HOSTNAMES + 1)
    )
    replace_once(
        variables,
        '\t\t\t{"ddns_hostname3_x", "", NULL, EVM_RESTART_DDNS},',
        '\t\t\t{"ddns_hostname3_x", "", NULL, EVM_RESTART_DDNS},\n' + extra_variables,
    )


def patch_cloudflare_zone_detection(root: Path) -> None:
    archive = root / "trunk/user/inadyn/inadyn-2.8.1.tar.xz"
    patch_file = root / "trunk/user/inadyn/inadyn-2.8.1.patch"
    member_name = "inadyn-2.8.1/plugins/cloudflare.c"

    with tarfile.open(archive, "r:xz") as tar:
        member = tar.extractfile(member_name)
        if member is None:
            raise RuntimeError(f"{archive}: {member_name} not found")
        original = member.read().decode("utf-8")

    old = '''\tconst char *record_type;
\tstruct cfdata *data;
\tsize_t len;
\tconst char *zone_name = info->creds.username;
\tint rc = RC_OK;

\tif (*zone_name == '\\0' || !strchr(zone_name, '.'))
\t{
\t\tlogit(LOG_ERR, "Invalid zone. Enter the Cloudflare zone in the username field.");
\t\treturn RC_DDNS_INVALID_OPTION;
\t}
'''
    new = '''\tconst char *record_type;
\tstruct cfdata *data;
\tsize_t len;
\tchar zone_name[SERVER_NAME_LEN];
\tchar *next_label;
\tint rc = RC_OK;

\tstrlcpy(zone_name, hostname->name, sizeof(zone_name));
\tif (!strchr(zone_name, '.')) {
\t\tlogit(LOG_ERR, "Invalid Cloudflare hostname: %s", hostname->name);
\t\treturn RC_DDNS_INVALID_OPTION;
\t}
'''
    if original.count(old) != 1:
        raise RuntimeError("Cloudflare setup anchor changed upstream")
    modified = original.replace(old, new)

    old = '''\tlen = snprintf(ctx->request_buf, ctx->request_buflen,
\t\t       CLOUDFLARE_ZONE_ID_REQUEST,
\t\t       zone_name,
\t\t       info->user_agent,
\t\t       info->creds.password);

\tif (len >= ctx->request_buflen) {
\t\tlogit(LOG_ERR, "Request for zone '%s' did not fit into buffer.", zone_name);
\t\treturn RC_BUFFER_OVERFLOW;
\t}

\trc = get_id(data->zone_id, MAX_ID, info, ctx->request_buf, len);
\tif (rc != RC_OK) {
\t\tlogit(LOG_ERR, "Zone '%s' not found.", zone_name);
\t\treturn rc;
\t}
'''
    new = '''\tfor (;;) {
\t\tlen = snprintf(ctx->request_buf, ctx->request_buflen,
\t\t\t       CLOUDFLARE_ZONE_ID_REQUEST,
\t\t\t       zone_name,
\t\t\t       info->user_agent,
\t\t\t       info->creds.password);

\t\tif (len >= ctx->request_buflen) {
\t\t\tlogit(LOG_ERR, "Request for zone '%s' did not fit into buffer.", zone_name);
\t\t\treturn RC_BUFFER_OVERFLOW;
\t\t}

\t\trc = get_id(data->zone_id, MAX_ID, info, ctx->request_buf, len);
\t\tif (rc == RC_OK)
\t\t\tbreak;

\t\tnext_label = strchr(zone_name, '.');
\t\tif (!next_label || !strchr(next_label + 1, '.')) {
\t\t\tlogit(LOG_ERR, "Cloudflare zone for '%s' not found.", hostname->name);
\t\t\treturn rc;
\t\t}
\t\tmemmove(zone_name, next_label + 1, strlen(next_label));
\t}
'''
    if modified.count(old) != 1:
        raise RuntimeError("Cloudflare zone request anchor changed upstream")
    modified = modified.replace(old, new)

    diff = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            modified.splitlines(keepends=True),
            fromfile="a/plugins/cloudflare.c",
            tofile="b/plugins/cloudflare.c",
        )
    )
    cleaned_diff = []
    for line in diff.splitlines(keepends=True):
        if line.startswith("+ ") and not line.startswith("+++ "):
            line = "+" + line[2:]
        if line.startswith("+"):
            line = line.rstrip(" \t\r\n") + ("\n" if line.endswith(("\n", "\r")) else "")
        cleaned_diff.append(line)
    diff = "".join(cleaned_diff)
    existing = patch_file.read_text(encoding="utf-8")
    marker = "Cloudflare zone auto-detection"
    if marker in existing:
        raise RuntimeError("Cloudflare customization already applied")
    patch_file.write_text(
        existing.rstrip() + f"\n\n# {marker}\n" + diff,
        encoding="utf-8",
    )


def patch_ddns_webui(root: Path) -> None:
    page = root / "trunk/user/www/n56u_ribbon_fixed/Advanced_DDNS_Content.asp"

    nvram_values = ",\n\t".join(
        ["ddns_hname"]
        + [f"'<% nvram_get_x(\"\",\"ddns_hostname{index}_x\"); %>'" for index in range(2, MAX_HOSTNAMES + 1)]
    )
    replace_once(
        page,
        "var ddns_hname = '<% nvram_get_x(\"\",\"ddns_hostname_x\"); %>';",
        "var ddns_hname = '<% nvram_get_x(\"\",\"ddns_hostname_x\"); %>';\n"
        f"var ddns_hnames = [\n\t{nvram_values}\n];",
    )

    helper = f'''
function is_cloudflare_easy() {{
\treturn document.form.ddns_server_x.value == "CLOUDFLARE.COM";
}}

function sync_cloudflare_fields() {{
\tif (!is_cloudflare_easy())
\t\treturn true;

\tvar raw = $("cf_hostnames").value.replace(/\\r/g, "").split(/\\n|,|;/);
\tvar names = [];
\tfor (var i = 0; i < raw.length; i++) {{
\t\tvar name = raw[i].replace(/^\\s+|\\s+$/g, "").toLowerCase();
\t\tif (name == "")
\t\t\tcontinue;
\t\tif (!/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(name) || name.indexOf(".") < 1) {{
\t\t\talert("域名格式不正确：" + name);
\t\t\treturn false;
\t\t}}
\t\tif (names.indexOf(name) < 0)
\t\t\tnames.push(name);
\t}}
\tif (names.length == 0 || names.length > {MAX_HOSTNAMES}) {{
\t\talert("请填写 1 至 {MAX_HOSTNAMES} 个完整域名，每行一个。");
\t\treturn false;
\t}}
\tfor (var index = 0; index < {MAX_HOSTNAMES}; index++) {{
\t\tvar field = index == 0 ? "ddns_hostname_x" : "ddns_hostname" + (index + 1) + "_x";
\t\tdocument.form[field].value = names[index] || "";
\t}}
\tif (document.form.ddns_passwd_x.value == "") {{
\t\talert("请填写 Cloudflare API Token。");
\t\tdocument.form.ddns_passwd_x.focus();
\t\treturn false;
\t}}
\tdocument.form.ddns_username_x.value = "";
\tdocument.form.ddns_ssl.value = "1";
\tdocument.form.ddns_source.value = "0";
\tdocument.form.ddns_checkip.value = $("cf_checkip").value;
\tdocument.form.ddns_period.value = "0";
\tdocument.form.ddns_ipv6.value = "0";
\tdocument.form.ddns2_server.value = "";
\treturn true;
}}
'''
    replace_once(page, "function init()\n{", helper + "\nfunction init()\n{")

    replace_once(
        page,
        '\tshowhide_div("row_ddns_hname2", e);\n\tshowhide_div("row_ddns_hname3", e);',
        '\tvar cf_easy = (v == "CLOUDFLARE.COM");\n'
        '\tshowhide_div("row_ddns_hname2", e && !cf_easy);\n'
        '\tshowhide_div("row_ddns_hname3", e && !cf_easy);\n'
        '\tshowhide_div("row_cf_checkip", cf_easy);\n'
        '\tshowhide_div("tbl_ddns2", !cf_easy);\n'
        '\tshowhide_div("tbl_common", !cf_easy);\n'
        '\tshowhide_div("row_ddns_user", e && !cf_easy);\n'
        '\tshowhide_div("row_ddns_wcard", !cf_easy);\n'
        '\tshowhide("cf_hostnames_wrap", cf_easy);\n'
        '\tshowhide("ddns_hostname_single", !cf_easy);\n'
        '\tif (cf_easy) {\n'
        '\t\t$("ddns_password_label").innerHTML = "Cloudflare API Token";\n'
        '\t\t$("ddns_hostname_label").innerHTML = "完整域名列表";\n'
        '\t\t$("cf_hostnames").value = ddns_hnames.filter(function(name) { return name != ""; }).join("\\n");\n'
        '\t\t$("cf_checkip").value = document.form.ddns_checkip.value;\n'
        '\t} else {\n'
        '\t\t$("ddns_password_label").innerHTML = "<#LANHostConfig_x_DDNSPassword_itemname#>";\n'
        '\t\t$("ddns_hostname_label").innerHTML = "<#LANHostConfig_x_DDNSHostNames_itemname#>";\n'
        '\t}',
    )
    replace_once(
        page,
        '\tshowhide_div("row_ddns_user", e);',
        '\tshowhide_div("row_ddns_user", e && !cf_easy);',
    )
    replace_once(
        page,
        '\tshowhide_div("row_ddns_wcard", 1);',
        '\tshowhide_div("row_ddns_wcard", !cf_easy);',
    )
    replace_once(
        page,
        '\tshowhide_div("row_ddns_ssl", (e && support_ddns_ssl()));',
        '\tshowhide_div("row_ddns_ssl", (e && !cf_easy && support_ddns_ssl()));',
    )
    replace_once(
        page,
        '\tshowhide_div("tbl_ddns2", 1);\n\tshowhide_div("tbl_common", 1);',
        '\tif (!is_cloudflare_easy()) {\n'
        '\t\tshowhide_div("tbl_ddns2", 1);\n'
        '\t\tshowhide_div("tbl_common", 1);\n'
        '\t}',
    )
    replace_once(
        page,
        "function validForm(){\n\tif(document.form.ddns_enable_x[0].checked){",
        "function validForm(){\n\tif(document.form.ddns_enable_x[0].checked){\n"
        "\t\tif (!sync_cloudflare_fields())\n\t\t\treturn false;",
    )

    original_input = '<input type="text" class="input" maxlength="64" size="48" style="width: 286px;" id="ddns_hostname_x" name="ddns_hostname_x" value="<% nvram_get_x("","ddns_hostname_x"); %>" onKeyPress="return is_string(this,event);" />'
    easy_input = f'''<span id="ddns_hostname_single">{original_input}</span>
                                                    <span id="cf_hostnames_wrap" style="display:none;">
                                                        <textarea id="cf_hostnames" rows="5" style="width: 286px;" placeholder="每行一个完整域名，例如：&#10;example.com&#10;home.example.com"></textarea>
                                                        <br><span class="help-block">最多 {MAX_HOSTNAMES} 个，可属于不同 Cloudflare Zone。</span>
                                                    </span>'''
    replace_once(page, original_input, easy_input)
    replace_once(
        page,
        '<tr id="row_ddns_hname1">\n'
        '                                            <th><a class="help_tooltip" href="javascript:void(0);" onmouseover="openTooltip(this,24,3);"><#LANHostConfig_x_DDNSHostNames_itemname#></a></th>',
        '<tr id="row_ddns_hname1">\n'
        '                                            <th id="ddns_hostname_label"><#LANHostConfig_x_DDNSHostNames_itemname#></th>',
    )

    hidden_fields = "\n".join(
        f'                                                <input type="hidden" name="ddns_hostname{index}_x" value="<% nvram_get_x("","ddns_hostname{index}_x"); %>">'
        for index in range(4, MAX_HOSTNAMES + 1)
    )
    replace_once(
        page,
        '                                        <tr id="row_ddns_user">',
        hidden_fields
        + '''
                                        <tr id="row_cf_checkip" style="display:none;">
                                            <th>公网 IP 接口</th>
                                            <td>
                                                <select id="cf_checkip" class="input">
                                                    <option value="0">自动（Cloudflare）</option>
                                                    <option value="16">api-ipv4.ip.sb</option>
                                                    <option value="22">api.ipify.org</option>
                                                </select>
                                            </td>
                                        </tr>
                                        <tr id="row_ddns_user">''',
    )
    replace_once(
        page,
        '<tr id="row_ddns_pass">\n'
        '                                            <th><a class="help_tooltip" href="javascript:void(0);" onmouseover="openTooltip(this,24,2);"><#LANHostConfig_x_DDNSPassword_itemname#></a></th>',
        '<tr id="row_ddns_pass">\n'
        '                                            <th id="ddns_password_label"><#LANHostConfig_x_DDNSPassword_itemname#></th>',
    )


def add_low_memory_guard(root: Path) -> None:
    scripts = root / "trunk/user/scripts"
    guard = scripts / "opt_guard_patch.sh"
    guard.write_text(
        '''#!/bin/sh

patch_guard()
{
    target="$1"
    [ -s "$target" ] || return 1
    grep -q "codex-low-memory-guard" "$target" && return 0

    awk '\\
        $0 == "ps -w > /tmp/ps" {\\
            print "memfree_kb=0";\\
            print "while read key value rest; do";\\
            print "    [ \\\"$key\\\" = \\\"MemFree:\\\" ] && memfree_kb=\\\"$value\\\" && break";\\
            print "done < /proc/meminfo";\\
            print "[ \\\"${memfree_kb:-0}\\\" -lt 12288 ] && exit 0";\\
            print "ps -w > /tmp/ps.new || exit 0";\\
            print "[ -s /tmp/ps.new ] || exit 0";\\
            print "mv -f /tmp/ps.new /tmp/ps";\\
            print "# codex-low-memory-guard";\\
            next;\\
        }\\
        { print }\\
    ' "$target" > "$target.codex" || return 1

    chmod 755 "$target.codex"
    mv -f "$target.codex" "$target"
}

attempt=0
while [ "$attempt" -lt 60 ]; do
    patch_guard /etc/storage/script/sh_opt_script_check.sh && break
    attempt=$((attempt + 1))
    sleep 5
done

patch_guard /tmp/script/_opt_script_check
        ''',
        encoding="utf-8",
    )

    makefile = scripts / "Makefile"
    replace_once(
        makefile,
        "\t$(ROMFSINST) -p +x $(THISDIR)/autostart.sh /usr/bin/autostart.sh",
        "\t$(ROMFSINST) -p +x $(THISDIR)/autostart.sh /usr/bin/autostart.sh\n"
        "\t$(ROMFSINST) -p +x $(THISDIR)/opt_guard_patch.sh /usr/bin/opt_guard_patch.sh",
    )

    autostart = scripts / "autostart.sh"
    replace_once(
        autostart,
        "#!/bin/sh\n#nvram set ntp_ready=0",
        "#!/bin/sh\n/usr/bin/opt_guard_patch.sh &\n#nvram set ntp_ready=0",
    )


def download_pinned_file(repository: str, revision: str, path: str, sha256: str) -> bytes:
    url = f"https://raw.githubusercontent.com/hiboyhiboy/{repository}/{revision}/{path}"
    request = urllib.request.Request(url, headers={"User-Agent": "Padavan-build"})
    with urllib.request.urlopen(request, timeout=30) as response:
        content = response.read()
    digest = hashlib.sha256(content).hexdigest()
    if digest != sha256:
        raise RuntimeError(f"{url}: expected {sha256}, got {digest}")
    return content


def patch_shadowsocks_subscription(root: Path) -> None:
    update_script = root / "trunk/user/shadowsocks/scripts/update_dlink.sh"
    replace_once(
        update_script,
        "#!/bin/sh\n#===================================================================",
        "#!/bin/sh\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin\n#===================================================================",
    )

    parser = root / "trunk/user/shadowsocks/ss/dlink.lua"
    replace_once(
        parser,
        "local stdout = io.popen('curl -k -s --connect-timeout 15 --retry 5 \"' .. url .. '\"')",
        "local stdout = io.popen('curl -k -s -A \"v2rayN/6.60\" --connect-timeout 15 --retry 5 \"' .. url .. '\"')",
    )
    replace_once(
        parser,
        "\t\tresult.alias = result.server .. ':' .. result.server_port",
        "\t\tresult.alias = tostring(result.server or '') .. ':' .. tostring(result.server_port or '')",
    )


def add_wechat_push(
    root: Path, hiboy_script_revision: str, hiboy_file_revision: str
) -> None:
    scripts = root / "trunk/user/scripts"
    web_root = root / "trunk/user/www/n56u_ribbon_fixed"

    revisions = {
        "opt-script": hiboy_script_revision,
        "opt-file": hiboy_file_revision,
    }
    downloaded = {}
    for name, (repository, path, sha256) in HIBOY_FILES.items():
        downloaded[name] = download_pinned_file(
            repository, revisions[repository], path, sha256
        )

    init_script = scripts / "hiboy_init.sh"
    init_script.write_bytes(downloaded["init.sh"])
    wx_script = scripts / "Sh45_wx_send.sh"
    wx_script.write_bytes(downloaded["Sh45_wx_send.sh"])

    wx_page = downloaded["Advanced_Extensions_wxsend.asp"].decode("utf-8")
    wx_page = wx_page.replace(
        "show_menu(8,<% nvram_get_x(\"\", \"wxsend_L2\"); %>,<% nvram_get_x(\"\", \"wxsend_L3\"); %>);",
        "show_menu(5,13,3);",
    )
    wx_page = wx_page.replace(
        "Advanced_Extensions_app22.asp", "Advanced_WeChatPush.asp"
    )
    wx_page = wx_page.replace(
        'name="sid_list" value="APP;LANHostConfig;General;"',
        'name="sid_list" value="WeChatPush;LANHostConfig;General;"',
    )
    wx_page = wx_page.replace(
        '<input type="hidden" name="action_script" value="">',
        '<input type="hidden" name="action_script" value="wechat_push_apply.sh">',
    )
    wx_page = wx_page.replace(
        "function button_updatewxsend(){",
        "function button_updatewxsend(){\n"
        "    document.form.action_script.value = \"wechat_push_apply.sh\";\n"
        "    applyRule();\n"
        "    return;",
    )
    (web_root / "Advanced_WeChatPush.asp").write_text(wx_page, encoding="utf-8")

    state = web_root / "state.js"
    replace_once(
        state,
        'tabtitle[12] = new Array("", "<#menu5_1_1#>","<#menu5_16_20#>");',
        'tabtitle[12] = new Array("", "<#menu5_1_1#>","<#menu5_16_20#>","微信推送");',
    )

    variables = root / "trunk/user/httpd/variables.c"
    wechat_fields = "\n".join(
        f'\t\t\t{{"app_{index}", "", NULL, FALSE}},'
        for index in [49, 50, 51, 52, 123, 124, 125, 126, 127, 128, 129, 130, 131]
    )
    replace_once(
        variables,
        "\tstruct svcLink svcLinks[] = {",
        "\tstruct variable variables_WeChatPush[] = {\n"
        + wechat_fields
        + '\n\t\t\t{"scripts.app_30.sh", "File", NULL, FALSE},\n'
        + '\t\t\t{"scripts.app_31.sh", "File", NULL, FALSE},\n'
        + "\t\t\t{0,0,0,0}\n\t};\n\n"
        + "\tstruct svcLink svcLinks[] = {",
    )
    replace_once(
        variables,
        '\t\t{"General",\t\t\tvariables_General},',
        '\t\t{"General",\t\t\tvariables_General},\n'
        '\t\t{"WeChatPush",\t\tvariables_WeChatPush},',
    )
    replace_once(
        state,
        'shadowsocks_array = new Array("","Shadowsocks.asp","Shadowsocks_log.asp");',
        'shadowsocks_array = new Array("","Shadowsocks.asp","Shadowsocks_log.asp","Advanced_WeChatPush.asp");',
    )

    makefile = scripts / "Makefile"
    replace_once(
        makefile,
        "\t$(ROMFSINST) -p +x $(THISDIR)/opt_guard_patch.sh /usr/bin/opt_guard_patch.sh",
        "\t$(ROMFSINST) -p +x $(THISDIR)/opt_guard_patch.sh /usr/bin/opt_guard_patch.sh\n"
        "\t$(ROMFSINST) -p +x $(THISDIR)/hiboy_init.sh /etc_ro/hiboy/init.sh\n"
        "\t$(ROMFSINST) -p +x $(THISDIR)/Sh45_wx_send.sh /etc_ro/hiboy/Sh45_wx_send.sh",
    )

    installer = scripts / "wechat_push_install.sh"
    installer.write_text(
        '''#!/bin/sh

mkdir -p /etc/storage/script /tmp/script
cp -f /etc_ro/hiboy/init.sh /etc/storage/script/init.sh
cp -f /etc_ro/hiboy/Sh45_wx_send.sh /etc/storage/script/Sh45_wx_send.sh
chmod 755 /etc/storage/script/init.sh /etc/storage/script/Sh45_wx_send.sh
cp -f /usr/bin/wechat_push_apply.sh /tmp/wechat_push_apply.sh
chmod 755 /tmp/wechat_push_apply.sh

/etc/storage/script/Sh45_wx_send.sh check >/dev/null 2>&1 &
''',
        encoding="utf-8",
    )
    replace_once(
        makefile,
        "\t$(ROMFSINST) -p +x $(THISDIR)/Sh45_wx_send.sh /etc_ro/hiboy/Sh45_wx_send.sh",
        "\t$(ROMFSINST) -p +x $(THISDIR)/Sh45_wx_send.sh /etc_ro/hiboy/Sh45_wx_send.sh\n"
        "\t$(ROMFSINST) -p +x $(THISDIR)/wechat_push_install.sh /usr/bin/wechat_push_install.sh",
    )

    apply_script = scripts / "wechat_push_apply.sh"
    apply_script.write_text(
        '''#!/bin/sh

/etc/storage/script/Sh45_wx_send.sh start >/dev/null 2>&1 &
mtd_storage.sh save >/dev/null 2>&1 &
''',
        encoding="utf-8",
    )
    replace_once(
        makefile,
        "\t$(ROMFSINST) -p +x $(THISDIR)/wechat_push_install.sh /usr/bin/wechat_push_install.sh",
        "\t$(ROMFSINST) -p +x $(THISDIR)/wechat_push_install.sh /usr/bin/wechat_push_install.sh\n"
        "\t$(ROMFSINST) -p +x $(THISDIR)/wechat_push_apply.sh /usr/bin/wechat_push_apply.sh",
    )

    autostart = scripts / "autostart.sh"
    replace_once(
        autostart,
        "/usr/bin/opt_guard_patch.sh &",
        "/usr/bin/opt_guard_patch.sh &\n/usr/bin/wechat_push_install.sh &",
    )

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("--hiboy-script-revision", required=True)
    parser.add_argument("--hiboy-file-revision", required=True)
    args = parser.parse_args()
    root = args.source.resolve()
    if not (root / "trunk").is_dir():
        raise SystemExit(f"Padavan source tree not found: {root}")

    add_nvram_fields(root)
    patch_cloudflare_zone_detection(root)
    patch_ddns_webui(root)
    add_low_memory_guard(root)
    patch_shadowsocks_subscription(root)
    add_wechat_push(
        root, args.hiboy_script_revision, args.hiboy_file_revision
    )
    print(f"Customized Padavan source at {root}")


if __name__ == "__main__":
    main()
