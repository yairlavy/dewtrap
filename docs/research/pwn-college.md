# pwn.college: vulnerability classes for dewtrap rules

This file maps what pwn.college teaches (fetched 2026-12-03) to rules a line-level regex scanner can ship. pwn.college is a hands-on security course platform (its course dojos are CSE 365, 466 and 598). Its core belt path (Intro to Cybersecurity, Program Security, System Security, Software Exploitation) is mostly C memory corruption and Linux system security, with web, crypto and network modules in the first dojo. Classes already being implemented in parallel (insecure randomness, ECB/DES/RC4, cookie flags, `mktemp`, `chmod 777`, `os.access`, zip slip, lxml XXE, regex injection, prototype pollution, mass assignment, `gets`/`strcpy`/`strcat`/`sprintf`, `printf(var)`, C `system()`) are left out.

## 1. Sources

Opened and read:

- https://pwn.college/dojos
- https://pwn.college/dojo/intro-to-cybersecurity
- https://pwn.college/intro-to-cybersecurity/web-security/
- https://pwn.college/intro-to-cybersecurity/intercepting-communication/
- https://pwn.college/intro-to-cybersecurity/cryptography/
- https://pwn.college/intro-to-cybersecurity/access-control/
- https://pwn.college/intro-to-cybersecurity/binary-exploitation/
- https://pwn.college/intro-to-cybersecurity/integrated-security/
- https://pwn.college/dojo/program-security
- https://pwn.college/program-security/program-security/
- https://pwn.college/program-security/return-oriented-programming/
- https://pwn.college/program-security/dynamic-allocator-misuse/
- https://pwn.college/program-security/program-exploitation/
- https://pwn.college/dojo/system-security
- https://pwn.college/system-security/sandboxing/
- https://pwn.college/system-security/race-conditions/
- https://pwn.college/system-security/kernel-security/
- https://pwn.college/system-security/system-exploitation/
- https://pwn.college/dojo/software-exploitation
- https://pwn.college/software-exploitation/format-string-exploits/
- https://pwn.college/software-exploitation/file-struct-exploits/
- https://pwn.college/software-exploitation/dynamic-allocator-exploitation/
- https://pwn.college/dojo/linux-luminarium (module titles only)

Not loaded (the fetch permission request timed out, so I did not retry): `/system-security/microarchitecture-exploitation/`, `/software-exploitation/exploitation-primitives/`, the community Web Security dojo (`/dojo/web-security~f98637a0`), the Privilege Escalation dojo, and the Linux Luminarium module pages (`pondering-path`, `perceiving-permissions`, `silly-shenanigans`). For those, rows use the module title and the public dojo listing only. Computing 101, Playing With Programs, Cryptographic Exploitation and the CTF archives were not opened. Module pages are public. Running the challenges needs an account and an SSH key.

## 2. Classes and proposed rules

Scope names are dewtrap's `Scope` values. `Any` is used where the files are Makefiles, compose/k8s YAML, sudoers or templates, which no narrower scope covers. In this table `|` inside a regex is written `\|` (Markdown). Section 3 has the raw regexes.

| Class (pwn.college) | Dojo / module | Static? | Scope | Regex (Rust `regex`, tested) | `unless` | Sev | Why |
|---|---|---|---|---|---|---|---|
| Path Traversal | Intro to Cybersecurity / Web Security | yes | Py | `os\.path\.join\([^)]*request\.(args\|form\|values\|json\|files\|GET\|POST)` | `(?i)(secure_filename\|basename\|safe_join)` | P1 | Request value joined into a filesystem path; `../` escapes the served directory. |
| Path Traversal | Intro to Cybersecurity / Web Security | yes | Js | `\bpath\.(join\|resolve)\([^)]*req\.(query\|params\|body)` | `(?i)(basename\|saniti[sz]e)` | P1 | Same as above for `path.join`/`path.resolve` with `req.*`. |
| Path Traversal 2, CMDi 2/6 (filter bypass) | Intro to Cybersecurity / Web Security | yes | PyJs | `` \.replace\(\s*(["'](\.\./\|\.\.\\\\\|;\|\\|\|&&\|\$\(\|`\|<script>)["']\|/(\\\.){2}\\?/+/g?)\s*,\s*["']{2}\s*\) `` | - | P2 | One-pass strip of `../`, `;`, `<script>` is bypassed with `....//`, `\n`, `<scr<script>ipt>`. |
| Command Injection (CMDi) | Intro to Cybersecurity / Web Security | yes | Script | `(^\|[;&\|]\s*\|\s)eval\s+["']?\$` | `eval\s+["']?\$\((ssh-agent\|dircolors\|brew shellenv\|pyenv init\|rbenv init)` | P1 | `eval` of a variable runs any shell syntax inside it. |
| CMDi 3/4 (injecting into a quoted argument) | Intro to Cybersecurity / Web Security | yes | Script | `\b(ba\|z\|da)?sh\s+-c\s+"[^"]*\$\{?[A-Za-z0-9_@*]` | - | P2 | Variable expanded inside a `sh -c` string becomes shell code, not an argument. |
| Command Injection (CMDi) | Intro to Cybersecurity / Web Security | yes | C | `\bpopen\(\s*[^"\s)]\|\bexecl?p?\([^)]*"-c"\s*,\s*[^"\s)]` | - | P1 | `popen` and `execl(sh, -c, x)` run a shell over a built string (C `system()` is your other rule). |
| Command Injection (CMDi) | Intro to Cybersecurity / Web Security | yes | Js | `\b(spawn\|spawnSync\|execFile\|execFileSync)\([^)]*\bshell\s*:\s*true` | - | P2 | `shell: true` turns the safe argv API back into shell parsing. |
| Command Injection (CMDi) | Intro to Cybersecurity / Web Security | yes | Py | `\bsubprocess\.(getoutput\|getstatusoutput)\(\s*(f["']\|[^"'\s)]\|["'][^"']*["']\s*(\+\|%\|\.format))\|\bcreate_subprocess_shell\(\s*(f["']\|[^"'\s)]\|["'][^"']*["']\s*(\+\|%\|\.format))\|\bcommands\.getoutput\(` | - | P1 | `getoutput`/`getstatusoutput`/`create_subprocess_shell` always use a shell; INJ-003 misses them. |
| Command Injection (CMDi) | Intro to Cybersecurity / Web Security | partial | Js | `(child_process\.\|(^\|[^.\w$]))(exec\|execSync)\(\s*[A-Za-z_$][\w$.]*\s*[,)]` | - | P2 | `exec(cmd)` with a prebuilt variable; INJ-004 only sees templates and `+` on the same line. |
| Cross-Site Scripting (XSS 3/4, reflected) | Intro to Cybersecurity / Web Security | yes | Py | `f"[^"]*<[A-Za-z/][^"]*\{[^}]*request\.(args\|form\|values\|cookies\|headers)\|f'[^']*<[A-Za-z/][^']*\{[^}]*request\.(args\|form\|values\|cookies\|headers)` | `\b(escape\|html\.escape\|markupsafe\.escape\|bleach\.clean)\(` | P1 | Flask view returns an HTML f-string with a request value in it. |
| XSS (and template injection) | Intro to Cybersecurity / Web Security | yes | Py | `render_template_string\(\s*([^"'\s)]\|f["']\|["'][^"']*["']\s*(%\|\+\|\.format))` | `render_template_string\(\s*[A-Z_][A-Z0-9_]*\s*[,)]` | P1 | Template source built at runtime: user data becomes Jinja code. |
| XSS 1/2 (stored) | Intro to Cybersecurity / Web Security | yes | Any | `\{\{[^}]*\\|\s*safe\s*\}\}\|\{%-?\s*autoescape\s+(false\|off)\b\|\bautoescape\s*=\s*False\b` | - | P2 | `|safe`, `autoescape false` or `autoescape=False` disables the only XSS defence in Jinja. |
| Cross-Site Request Forgery (CSRF) | Intro to Cybersecurity / Web Security | yes | Py | `@csrf_exempt\b\|WTF_CSRF_(ENABLED\|CHECK_DEFAULT)["']?\]?\s*=\s*False` | - | P2 | CSRF protection switched off for a view or the whole app. |
| CSRF 1 (forged GET to /publish) | Intro to Cybersecurity / Web Security | partial | PyJs | `` (@\w+\.(route\|get)\|\b(app\|router)\.get)\(\s*["'`][^"'`]*/(publish\|delete\|remove\|transfer\|update\|approve\|reset)\b `` | `methods\s*=\s*\[[^\]]*["'](POST\|PUT\|PATCH\|DELETE)` | P3 | Action-named route reachable by GET; any page can trigger it with an `<img>`. |
| Authentication Bypass 1/2 | Intro to Cybersecurity / Web Security | partial | PyJs | `request\.cookies(\.get\(\|\[)\s*["'](user\|username\|user_?id\|uid\|role\|is_?admin\|admin\|session_user\|logged_in)["']\|request\.(args\|GET)(\.get\(\|\[)\s*["'](role\|is_?admin\|admin\|session_user\|logged_in\|as_user)["']\|\breq\.cookies(\.\|\[["'])(user\|username\|userId\|user_id\|uid\|role\|isAdmin\|is_admin\|admin)\b\|\breq\.query\.(role\|isAdmin\|is_admin\|admin\|asUser)\b` | - | P2 | User or role read from an unsigned cookie or URL parameter; the client chooses it. |
| SQL Injection (SQLi 1-5) | Intro to Cybersecurity / Web Security | yes | PyJs | `` =\s*(f"(?i:\s*(select\|insert\|update\|delete\|with)\s)[^"]*\{\|f'(?i:\s*(select\|insert\|update\|delete\|with)\s)[^']*\{\|"(?i:\s*(select\|insert\|update\|delete)\s)[^"]*"\s*(%\|\+\|\.format\()\|'(?i:\s*(select\|insert\|update\|delete)\s)[^']*'\s*(%\|\+\|\.format\()\|`(?i:\s*(select\|insert\|update\|delete)\s)[^`]*\$\{) `` | - | P1 | SQL text built with f-string, `+`, `%` or `${}` into a variable, then executed later. |
| Same-Origin Policy (slides) | Intro to Cybersecurity / Web Security | yes | Js | `\.postMessage\([^;]*,\s*["']\*["']` | - | P2 | `postMessage(data, "*")` hands data to whatever origin is in the target window. |
| Sniffing Cookies, Man-in-the-Middle | Intro to Cybersecurity / Intercepting Communication | yes | PyJs | `` \bftplib\.FTP\(\|\btelnetlib\.Telnet\(\|\b(requests\|httpx)\.(get\|post\|put\|patch\|delete\|request)\([^)]*["']http://\|\b(fetch\|got\|axios\.(get\|post\|put\|delete))\(\s*["'`]http://\|\bnew\s+WebSocket\(\s*["'`]ws:// `` | `localhost\|127\.0\.0\.1\|\[::1\]` | P3 | FTP, Telnet, `http://` and `ws://` to remote hosts: anyone on the path reads and edits it. |
| Man-in-the-Middle | Intro to Cybersecurity / Intercepting Communication | yes | Script | `\bcurl\b[^\|;&]*\s-[A-Za-z]*k[A-Za-z]*\b\|\bcurl\b[^\|;&]*\s--insecure\b\|\bwget\b[^\|;&]*--no-check-certificate\|http\.sslVerify\s+false\|\bGIT_SSL_NO_VERIFY=\|\bpip3?\s+install\b[^\|;&]*--trusted-host` | - | P2 | `curl -k`, `--no-check-certificate`, `sslVerify false`, `--trusted-host`: TLS without authentication. |
| Man-in-the-Middle | Intro to Cybersecurity / Intercepting Communication | yes | Script | `\b(curl\|wget)\b[^\|;&]*\\|\s*(sudo\s+)?(-E\s+)?(ba\|z\|da)?sh\b` | - | P2 | Downloaded script runs unverified; whoever controls the server or path controls the box. |
| Man-in-the-Middle | Intro to Cybersecurity / Intercepting Communication | yes | Script | `\b(curl\|wget)\b[^\|;&]*\shttp://\|^\s*ADD\s+http://` | `localhost\|127\.0\.0\.1` | P2 | Build pulls code over plain HTTP; an on-path attacker swaps it. |
| UDP Spoofing 1-4 | Intro to Cybersecurity / Intercepting Communication | partial | PyJs | `\b(request\.remote_addr\|client_address\[0\]\|addr\[0\])\s*(==\|!=\|\bin\b\|not\s+in)\|\breq\.(ip\|socket\.remoteAddress\|connection\.remoteAddress)\s*(===?\|!==?)\|\.(includes\|indexOf)\(\s*req\.(ip\|socket\.remoteAddress)` | - | P3 | Trust decided by source address, which UDP and proxies let the sender forge. |
| Many-time Pad, AES-CBC Tampering | Intro to Cybersecurity / Cryptography | yes | PyJs | `(?i)\b(iv\|nonce)\s*[:=]\s*(b["']\|bytes\(\s*\d+\s*\)\|bytearray\(\s*\d+\s*\)\|Buffer\.alloc\(\|Buffer\.from\(\s*["'])\|AES\.new\([^)]*MODE_\w+\s*,\s*(iv\s*=\s*\|nonce\s*=\s*)?(b["']\|bytes\(\s*\d+\s*\))\|createCipheriv\([^,]+,[^,]+,\s*(Buffer\.alloc\(\|Buffer\.from\(\s*["']\|["'])` | - | P1 | Fixed or zero IV/nonce reuses the keystream (CTR/GCM) or leaks equal prefixes (CBC). |
| XOR, One-time Pad, Many-time Pad | Intro to Cybersecurity / Cryptography | yes | PyJs | `(?i)\^\s*[\w.]*key\w*\[\s*\w+\s*%\s*len\(\|\bzip\([^)]*\bcycle\(\s*\w*key\|\^\s*\w*key\w*\.charCodeAt\(\s*\w+\s*%` | - | P2 | Repeating-key XOR is a many-time pad: two ciphertexts XOR to the plaintexts. |
| AES-CBC-POA (padding oracle) | Intro to Cybersecurity / Cryptography | yes | PyJs | `` (?i)["'`][^"'`]*\b(invalid\|bad\|incorrect\|wrong)\s+padding\b `` | - | P2 | A distinct padding error message is the oracle that decrypts and forges CBC data. |
| AES-CBC Tampering, One-time Pad Tampering | Intro to Cybersecurity / Cryptography | partial | PyJs | `\bMODE_(CBC\|CTR\|OFB\|CFB)\b\|["']aes-\d{3}-(cbc\|ctr\|ofb\|cfb)["']` | `(?i)hmac` | P3 | CBC/CTR without a MAC is malleable; the MAC may be on another line, hence partial. |
| SHA 1 (partial hash match) | Intro to Cybersecurity / Cryptography | yes | PyJs | `\.(hex)?digest\(\)\s*(\[\s*:\s*\d+\s*\]\s*)?(==\|!=)\|(==\|!=)\s*[\w.()]*\.(hex)?digest\(\)\|\.digest\([^)]*\)\s*(\.slice\([^)]*\)\s*)?(===?\|!==?)\|(===?\|!==?)\s*[\w.]*\.digest\(` | `compare_digest\|timingSafeEqual` | P2 | Truncated digests are brute-forceable; `==` on MACs leaks timing. |
| RSA Signatures | Intro to Cybersecurity / Cryptography | yes | Py | `\bpow\(\s*[^,]+,\s*([\w.]*\.)?(e\|d)\s*,\s*([\w.]*\.)?n\s*\)\|\.(_encrypt\|_decrypt)\(` | - | P2 | Raw `pow(m, d, n)` signs with no padding; RSA is multiplicative, so signatures forge. |
| RSA 2 (factoring n), DHKE | Intro to Cybersecurity / Cryptography | yes | PyJs | `(RSA\.generate\(\s*\|\bkey_size\s*=\s*\|\bmodulusLength\s*:\s*)(512\|768\|1024)\b\|\bpublic_exponent\s*=\s*(1\|3)\b` | - | P1 | 512-1024-bit RSA/DH and e=3 are factorable or attackable. |
| TLS 1/2 (Trust) | Intro to Cybersecurity / Cryptography | yes | Py | `\bssl\._create_unverified_context\b\|\bCERT_NONE\b\|\bcheck_hostname\s*=\s*False\b` | - | P1 | Certificate or hostname checks off: any certificate is trusted. WEB-001 only sees `verify=False`. |
| Access Control level4/5 (SETUID) | Intro to Cybersecurity / Access Control | yes | Script | `\bchmod\s+(-[A-Za-z]+\s+)*([ugoa]*[ua][ugoa]*\+[rwxXt]*s\|\+[rwxXt]*s\|0?[46][0-7]{3})\b` | - | P1 | Setuid binary runs with the owner's rights; with GTFOBins-style tools that is root. |
| Access Control level4/5 (SETUID) | Intro to Cybersecurity / Access Control | yes | Py | `\bos\.(chmod\|fchmod)\([^)]*(\b0o[46][0-7]{3}\b\|S_ISUID)` | - | P1 | Same, set from Python. |
| Privilege escalation (Access Control) | Intro to Cybersecurity / Access Control | yes | Any | `NOPASSWD:\s*ALL\b` | - | P2 | Any shell in the account is root without a password. |
| Access Control level1-3 (permission bits) | Intro to Cybersecurity / Access Control | yes | Script | `\bchmod\s+(-[A-Za-z]+\s+)*(0?[0-7]?[0-7][0-7][2367]\b\|[ugoa]*[oa][ugoa]*\+[rwxX]*w)\|\bumask\s+0+\s*$` | `\bchmod\s+(-[A-Za-z]+\s+)*0?[01]?777\b` | P2 | 666, o+w, a+w, `umask 000`: other users can rewrite the file (777 is your other rule). |
| Access Control level1-3 (permission bits) | Intro to Cybersecurity / Access Control | yes | Py | `\bos\.(chmod\|fchmod)\([^)]*\b0o[0-7]?[0-7][0-7][2367]\b\|\bos\.umask\(\s*0(o0+)?\s*\)` | `0o[01]?777\b` | P2 | Same from `os.chmod`/`os.umask`. |
| Access Control (SETUID), Privilege Escalation | Intro to Cybersecurity / Access Control | yes | C | `^\s*(setuid\|setgid\|seteuid\|setegid\|setresuid\|setresgid\|setreuid\|setregid)\([^;]*\)\s*;` | - | P1 | If the privilege drop fails, the program keeps running as root. |
| Access Control (least privilege) | Intro to Cybersecurity / Access Control | partial | Script | `^\s*USER\s+(root\|0)(:\S+)?\s*$` | - | P3 | Container runs as root; a later `USER app` line makes this a false positive. |
| Race Conditions (filesystem) | System Security / Race Conditions | yes | Py, Js, C | `` \b(open\|fopen\|creat\|openSync\|writeFile\|writeFileSync\|createWriteStream)\(\s*f?["'`]/tmp/ `` | - | P2 | Fixed name in shared `/tmp`: another user pre-creates it or swaps in a symlink. |
| Race Conditions (filesystem TOCTOU) | System Security / Race Conditions | yes | C | `\baccess\([^)]*\b[RWXF]_OK\b` | - | P2 | C twin of your `os.access` rule: check then open is a race window. |
| Your First Overflow, Bounds Breaker | Intro to Cybersecurity / Binary Exploitation; Program Security / Program Security | yes | C | `\b(v?f\|v?s)?scanf\s*\([^;]*"[^"]*%(\[[^\]]*\]\|l?s)` | - | P1 | `%s` and `%[` with no width write past the buffer. |
| Your First Overflow (stack buffer overflow) | Intro to Cybersecurity / Binary Exploitation | yes | C | `\b(vsprintf\|wcscpy\|wcscat\|stpcpy)\s*\(` | - | P1 | `vsprintf`, `wcscpy`, `wcscat`, `stpcpy`: the unbounded siblings your list does not name. |
| Precision, Bounds Breaker | Intro to Cybersecurity / Binary Exploitation; Program Security | yes | C | `\b(strncpy\|strncat\|memcpy\|memmove)\([^;]*,\s*strlen\(\|\bstrncat\([^;]*,\s*sizeof\b` | - | P2 | Bound taken from the source (`strlen(src)`) or `strncat(.., sizeof)`: still overflows. |
| Program Security (stack corruption) | Program Security / Program Security | yes | C | `\balloca\(\s*[^)0-9\s]\|\b(char\|int\|unsigned\s+char\|u?int(8\|16\|32\|64)_t)\s+\w+\[\s*[a-z_][a-z0-9_]*\s*\]\s*;` | - | P2 | `alloca(n)`/VLA with an input-controlled size smashes or jumps the stack. |
| Casting Catastrophe (integer overflow) | Program Security / Program Security | partial | C | `\b(malloc\|realloc)\([^;]*\b\w+\s*\*\s*\w+` | - | P3 | `n * size` can wrap to a tiny allocation; `calloc` checks it. |
| Stack Summoning (free() on a stack pointer) | Program Security / Dynamic Allocator Misuse | yes | C | `\bfree\(\s*&` | - | P1 | Freeing a non-heap address corrupts the allocator; it is the exploit primitive in the module. |
| Use After Free (Freebie, Freebin Feint) | Program Security / Dynamic Allocator Misuse | partial | C | `\bfree\(\s*[\w.>-]+\s*\)\s*;` | `=\s*NULL\b` | P3 | Pointer left dangling after `free`; only same-line `= NULL` is visible, so noisy. |
| Basic Shellcode, Hijack to (Mapped) Shellcode | Intro to Cybersecurity / Binary Exploitation | yes | Any | `PROT_WRITE[^;]*PROT_EXEC\|PROT_EXEC[^;]*PROT_WRITE\|\bmprotect\([^;]*,\s*7\s*\)\|PAGE_EXECUTE_READWRITE` | - | P1 | Writable and executable memory is where injected shellcode runs. |
| PIEs, Loop Lunacy, Canary Conundrum (mitigations) | Binary Exploitation; Program Security | yes | Any | `-fno-stack-protector\b\|-z\s*execstack\b\|-Wl,-z,execstack\b\|\s-no-pie\b\|\s-fno-pie\b\|-z\s*norelro\b\|-Wl,-z,norelro\b\|-D_FORTIFY_SOURCE=0\b\|-U_FORTIFY_SOURCE\b` | - | P2 | No canary, exec stack, no PIE, no RELRO, no FORTIFY: each one is an exploit step removed. |
| Return to YanLand (ASLR off), PIEs | Program Security / Program Exploitation | yes | Any | `(echo\|printf)\s+0\s*>\s*/proc/sys/kernel/randomize_va_space\|kernel\.randomize_va_space\s*=\s*0\b\|\bsetarch\b.*\s(-R\|--addr-no-randomize)\b\|\bADDR_NO_RANDOMIZE\b` | - | P2 | Turning off ASLR makes every address fixed and known. |
| Format String Exploits | Software Exploitation / Format String Exploits | yes | C | `\b(fprintf\|dprintf\|syslog)\(\s*[^,]+,\s*[^"\s][^,)]*\)\s*;\|\bsnprintf\(\s*[^,]+,\s*[^,]+,\s*[^"\s][^,)]*\)\s*;` | `\b(_\|gettext\|N_)\(` | P1 | `fprintf`/`dprintf`/`syslog`/`snprintf` with a variable format: `%n` writes memory. |
| Format String Exploits (shell analogue) | Software Exploitation / Format String Exploits | yes | Script | `\bprintf\s+(-v\s+\w+\s+)?["']?\$` | - | P3 | Shell `printf "$x"` interprets `%` and `\` in data. |
| Format String Exploits (Python analogue) | Software Exploitation / Format String Exploits | yes | Py | `request\.(args\|form\|values\|json\|cookies\|headers)(\.get\([^)]*\)\|\[[^\]]*\])\s*\.format(_map)?\(` | - | P2 | User string as a `str.format` template reads attributes (`{0.__globals__}`). |
| seccomp-* challenges | System Security / Sandboxing | yes | Any | `\bseccomp_init\(\s*SCMP_ACT_ALLOW\s*\)\|\bSyscallFilter\(\s*(defaction\s*=\s*)?ALLOW\b` | - | P2 | Default-allow filter is a denylist; arch32 and missed syscalls get through. |
| chroot-escape-basic, chroot-proper | System Security / Sandboxing | partial | Any | `\b(os\.)?chroot\(` | `\bchdir\(` | P3 | `chroot` without `chdir("/")` and a privilege drop is escapable; the chdir is often on the next line. |
| mount-namespace, mount-bindmount, mount-cleanup | System Security / Sandboxing | yes | Any | `--privileged\b\|--cap-add[= ](ALL\|SYS_ADMIN\|SYS_PTRACE\|SYS_MODULE\|DAC_READ_SEARCH)\b\|--security-opt[= ](seccomp\|apparmor)[=:]unconfined\|/var/run/docker\.sock\|--pid[= ]host\b\|\s-v\s+/:/\|^\s*privileged:\s*true\b\|^\s*hostPID:\s*true\b\|^\s*allowPrivilegeEscalation:\s*true\b\|^\s*-\s*SYS_ADMIN\s*$\|seccomp:unconfined` | - | P1 | Privileged, extra caps, unconfined seccomp, host PID, docker.sock or `/` mounted: the sandbox is gone. |
| process-isolation (sandbox escape) | System Security / Sandboxing | yes | Js | `\bvm\.(runInNewContext\|runInContext\|runInThisContext\|compileFunction)\(\|\bnew\s+vm\.Script\(\|require\(\s*["']vm2["']\s*\)\|\bfrom\s+["']vm2["']` | `` \bvm\.\w+\(\s*["'`][^"'`$]*["'`]\s*[,)] `` | P1 | Node `vm` is not a security boundary and `vm2` is abandoned with known escapes. |
| Kernel Security level6-12 (buggy device) | System Security / Kernel Security | partial | C | `\bcopy_(from\|to)_user\(` | `\bsizeof\b` | P3 | User-chosen length into `copy_from_user`; the bounds check may be above. |
| Pondering PATH | Linux Luminarium / Pondering PATH | yes | Script | `\b(LD_LIBRARY_)?PATH[=\s]["']?(\.?:\|[^"'\s#]*:(\.?["']?(\s\|$)\|:\|\.:))` | - | P2 | `.` or an empty entry in PATH runs a planted `ls` from the current directory. |
| Daring Destruction | Linux Luminarium / Daring Destruction | yes | Script | `\brm\s+(-[A-Za-z]+\s+)*-[A-Za-z]*[rR][A-Za-z]*\s+(-[A-Za-z]+\s+)*["']?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?["']?/` | `:\?` | P2 | Empty or unset variable turns `rm -rf "$X/"` into `rm -rf /`. |
| File Globbing | Linux Luminarium / File Globbing | partial | Script | `\b(rm\|chmod\|chown\|tar\|cp\|mv)\s+[^\|;&#]*\s\*(\s\|$)` | `\s--\s` | P3 | A file named `-rf` or `--checkpoint-action=` expands into an option. |
| Return Oriented Programming (Loose Link ... Libc Lottery) | Program Security / Return Oriented Programming | no | - | - | - | - | Exploit technique on top of an overflow; the code-level cause is the overflow rule. |
| Heap metadata corruption, tcache poisoning, safe-linking bypass, consolidation | Program Security / Dynamic Allocator Misuse; Software Exploitation / Dynamic Allocator Exploitation | no | - | - | - | - | Needs heap state across many calls; nothing on one line shows it. |
| Overlapping allocations, double free | Dynamic Allocator Misuse | no | - | - | - | - | Needs pointer aliasing and lifetime analysis. |
| FILE struct exploits, vtable hijack | Software Exploitation / File Struct Exploits | no | - | - | - | - | Abuse of glibc internals after a write primitive exists. |
| Stack canary leaks, Lingering Leftover, Latent Leak (uninitialized data) | Program Security / Program Security | no | - | - | - | - | Whether a buffer is initialized before it is sent needs data flow. |
| GOT overwrite | Software Exploitation / Format String Exploits | no | - | - | - | - | Consequence of a write primitive; only `-z norelro` (build rule) is visible. |
| Shellcode under filters (Syscall Smuggler, Byte Budget, ...) | Program Security / Program Security | no | - | - | - | - | Attacker skill, not a code pattern; only RWX memory is visible. |
| Logic races, multi-connection races, signal reentrancy | System Security / Race Conditions | no | - | - | - | - | Shared state and interleavings span functions and threads. |
| Kernel device bugs, KASLR bypass, kernel shellcode | System Security / Kernel Security; System Exploitation | no | - | - | - | - | Bounds and lifetime bugs in ioctl handlers need type and flow analysis. |
| Microarchitecture exploitation (side channels) | System Security / Microarchitecture Exploitation | no | - | - | - | - | Page did not load; Spectre-style leaks depend on compiled code and CPU, not source text. |
| seccomp allowlist gaps (linkat, fchdir, chroot allowed) | System Security / Sandboxing | no | - | - | - | - | Which syscall set is safe is a policy question across the whole filter. |
| ARP poisoning, UDP spoofing, scanning, DoS, firewall rules | Intro to Cybersecurity / Intercepting Communication | no | - | - | - | - | Network and host configuration, not application code. |
| Reverse engineering, crackmes | Intro to Cybersecurity / Reverse Engineering; Program Security / Reverse Engineering | no | - | - | - | - | Skill module; teaches reading binaries, not a bug class. |
| MAC model questions (levels 13-19) | Intro to Cybersecurity / Access Control | no | - | - | - | - | Policy reasoning, no code. |
| Custom VM bugs (Yan85) | Program Security / Program Exploitation; System Exploitation | no | - | - | - | - | Bespoke interpreter logic. |
| XSS via `fetch()` + cookie theft (XSS 5-7), CSRF chains (CSRF 3-5) | Intro to Cybersecurity / Web Security | no | - | - | - | - | Chains of the XSS/CSRF/cookie rules above; no separate code shape. |

## 3. Examples (raw regex, one bad line, one good line)

All lines below are from the test set. `partial` rows are included too, marked.

### Path Traversal (Py, P1)

```text
pattern: os\.path\.join\([^)]*request\.(args|form|values|json|files|GET|POST)
unless:  (?i)(secure_filename|basename|safe_join)
bad:     path = os.path.join(BASE, request.args.get("file"))
good:    path = os.path.join(BASE, secure_filename(request.args.get("file")))
```

### Path Traversal (Js, P1)

```text
pattern: \bpath\.(join|resolve)\([^)]*req\.(query|params|body)
unless:  (?i)(basename|saniti[sz]e)
bad:     const p = path.join(__dirname, "files", req.query.file);
good:    const p = path.join(__dirname, "files", path.basename(req.query.file));
```

### Path Traversal 2, CMDi 2/6 (filter bypass) (PyJs, P2)

```text
pattern: \.replace\(\s*(["'](\.\./|\.\.\\\\|;|\||&&|\$\(|`|<script>)["']|/(\\\.){2}\\?/+/g?)\s*,\s*["']{2}\s*\)
bad:     path = path.replace("../", "")
good:    path = os.path.realpath(os.path.join(BASE, name))
```

### Command Injection (CMDi) (Script, P1)

```text
pattern: (^|[;&|]\s*|\s)eval\s+["']?\$
unless:  eval\s+["']?\$\((ssh-agent|dircolors|brew shellenv|pyenv init|rbenv init)
bad:     eval "$1"
good:    "${cmd[@]}"
```

### CMDi 3/4 (injecting into a quoted argument) (Script, P2)

```text
pattern: \b(ba|z|da)?sh\s+-c\s+"[^"]*\$\{?[A-Za-z0-9_@*]
bad:     bash -c "tar xf $ARCHIVE"
good:    bash -c 'tar xf "$1"' _ "$ARCHIVE"
```

### Command Injection (CMDi) (C, P1)

```text
pattern: \bpopen\(\s*[^"\s)]|\bexecl?p?\([^)]*"-c"\s*,\s*[^"\s)]
bad:     FILE *f = popen(cmd, "r");
good:    FILE *f = popen("ls -l /challenge", "r");
```

### Command Injection (CMDi) (Js, P2)

```text
pattern: \b(spawn|spawnSync|execFile|execFileSync)\([^)]*\bshell\s*:\s*true
bad:     spawn(cmd, args, { shell: true });
good:    spawn("git", ["log", branch]);
```

### Command Injection (CMDi) (Py, P1)

```text
pattern: \bsubprocess\.(getoutput|getstatusoutput)\(\s*(f["']|[^"'\s)]|["'][^"']*["']\s*(\+|%|\.format))|\bcreate_subprocess_shell\(\s*(f["']|[^"'\s)]|["'][^"']*["']\s*(\+|%|\.format))|\bcommands\.getoutput\(
bad:     out = subprocess.getoutput(f"ping -c1 {host}")
good:    out = subprocess.getoutput("uname -a")
```

### Command Injection (CMDi) (Js, P2, partial)

```text
pattern: (child_process\.|(^|[^.\w$]))(exec|execSync)\(\s*[A-Za-z_$][\w$.]*\s*[,)]
bad:     const out = execSync(cmd);
good:    const m = re.exec(line);
```

### Cross-Site Scripting (XSS 3/4, reflected) (Py, P1)

```text
pattern: f"[^"]*<[A-Za-z/][^"]*\{[^}]*request\.(args|form|values|cookies|headers)|f'[^']*<[A-Za-z/][^']*\{[^}]*request\.(args|form|values|cookies|headers)
unless:  \b(escape|html\.escape|markupsafe\.escape|bleach\.clean)\(
bad:     return f"<p>Hello {request.args.get('name')}</p>"
good:    return f"<p>Hello {escape(request.args.get('name'))}</p>"
```

### XSS (and template injection) (Py, P1)

```text
pattern: render_template_string\(\s*([^"'\s)]|f["']|["'][^"']*["']\s*(%|\+|\.format))
unless:  render_template_string\(\s*[A-Z_][A-Z0-9_]*\s*[,)]
bad:     return render_template_string(f"<h1>{name}</h1>")
good:    return render_template_string(PAGE, name=name)
```

### XSS 1/2 (stored) (Any, P2)

```text
pattern: \{\{[^}]*\|\s*safe\s*\}\}|\{%-?\s*autoescape\s+(false|off)\b|\bautoescape\s*=\s*False\b
bad:     <div>{{ comment | safe }}</div>
good:    <div>{{ comment }}</div>
```

### Cross-Site Request Forgery (CSRF) (Py, P2)

```text
pattern: @csrf_exempt\b|WTF_CSRF_(ENABLED|CHECK_DEFAULT)["']?\]?\s*=\s*False
bad:     @csrf_exempt
good:    app.config["WTF_CSRF_ENABLED"] = True
```

### CSRF 1 (forged GET to /publish) (PyJs, P3, partial)

```text
pattern: (@\w+\.(route|get)|\b(app|router)\.get)\(\s*["'`][^"'`]*/(publish|delete|remove|transfer|update|approve|reset)\b
unless:  methods\s*=\s*\[[^\]]*["'](POST|PUT|PATCH|DELETE)
bad:     @app.route("/publish")
good:    @app.route("/publish", methods=["POST"])
```

### Authentication Bypass 1/2 (PyJs, P2, partial)

```text
pattern: request\.cookies(\.get\(|\[)\s*["'](user|username|user_?id|uid|role|is_?admin|admin|session_user|logged_in)["']|request\.(args|GET)(\.get\(|\[)\s*["'](role|is_?admin|admin|session_user|logged_in|as_user)["']|\breq\.cookies(\.|\[["'])(user|username|userId|user_id|uid|role|isAdmin|is_admin|admin)\b|\breq\.query\.(role|isAdmin|is_admin|admin|asUser)\b
bad:     username = flask.request.cookies.get("session_user")
good:    user_id = session.get("user_id")
```

### SQL Injection (SQLi 1-5) (PyJs, P1)

```text
pattern: =\s*(f"(?i:\s*(select|insert|update|delete|with)\s)[^"]*\{|f'(?i:\s*(select|insert|update|delete|with)\s)[^']*\{|"(?i:\s*(select|insert|update|delete)\s)[^"]*"\s*(%|\+|\.format\()|'(?i:\s*(select|insert|update|delete)\s)[^']*'\s*(%|\+|\.format\()|`(?i:\s*(select|insert|update|delete)\s)[^`]*\$\{)
bad:     query = f"SELECT rowid, * FROM users WHERE username = '{username}'"
good:    query = "SELECT rowid, * FROM users WHERE username = ?"
```

### Same-Origin Policy (slides) (Js, P2)

```text
pattern: \.postMessage\([^;]*,\s*["']\*["']
bad:     window.parent.postMessage({ token }, "*");
good:    window.parent.postMessage({ token }, "https://app.example.com");
```

### Sniffing Cookies, Man-in-the-Middle (PyJs, P3)

```text
pattern: \bftplib\.FTP\(|\btelnetlib\.Telnet\(|\b(requests|httpx)\.(get|post|put|patch|delete|request)\([^)]*["']http://|\b(fetch|got|axios\.(get|post|put|delete))\(\s*["'`]http://|\bnew\s+WebSocket\(\s*["'`]ws://
unless:  localhost|127\.0\.0\.1|\[::1\]
bad:     ftp = ftplib.FTP("files.corp.example")
good:    ftp = ftplib.FTP_TLS("files.corp.example")
```

### Man-in-the-Middle (Script, P2)

```text
pattern: \bcurl\b[^|;&]*\s-[A-Za-z]*k[A-Za-z]*\b|\bcurl\b[^|;&]*\s--insecure\b|\bwget\b[^|;&]*--no-check-certificate|http\.sslVerify\s+false|\bGIT_SSL_NO_VERIFY=|\bpip3?\s+install\b[^|;&]*--trusted-host
bad:     RUN curl -fsSLk https://x.example/y.tgz -o y.tgz
good:    RUN curl -fsSL https://x.example/y.tgz -o y.tgz
```

### Man-in-the-Middle (Script, P2)

```text
pattern: \b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(-E\s+)?(ba|z|da)?sh\b
bad:     RUN curl -fsSL https://get.example.sh | sh
good:    curl -fsSL https://x.example/install.sh -o install.sh && sha256sum -c install.sh.sha256 && sh install.sh
```

### Man-in-the-Middle (Script, P2)

```text
pattern: \b(curl|wget)\b[^|;&]*\shttp://|^\s*ADD\s+http://
unless:  localhost|127\.0\.0\.1
bad:     RUN wget http://mirror.example.org/tool.tar.gz
good:    RUN wget https://mirror.example.org/tool.tar.gz
```

### UDP Spoofing 1-4 (PyJs, P3, partial)

```text
pattern: \b(request\.remote_addr|client_address\[0\]|addr\[0\])\s*(==|!=|\bin\b|not\s+in)|\breq\.(ip|socket\.remoteAddress|connection\.remoteAddress)\s*(===?|!==?)|\.(includes|indexOf)\(\s*req\.(ip|socket\.remoteAddress)
bad:     if addr[0] == "10.0.0.1":
good:    if verify_hmac(packet, key):
```

### Many-time Pad, AES-CBC Tampering (PyJs, P1)

```text
pattern: (?i)\b(iv|nonce)\s*[:=]\s*(b["']|bytes\(\s*\d+\s*\)|bytearray\(\s*\d+\s*\)|Buffer\.alloc\(|Buffer\.from\(\s*["'])|AES\.new\([^)]*MODE_\w+\s*,\s*(iv\s*=\s*|nonce\s*=\s*)?(b["']|bytes\(\s*\d+\s*\))|createCipheriv\([^,]+,[^,]+,\s*(Buffer\.alloc\(|Buffer\.from\(\s*["']|["'])
bad:     iv = b"\x00" * 16
good:    iv = os.urandom(16)
```

### XOR, One-time Pad, Many-time Pad (PyJs, P2)

```text
pattern: (?i)\^\s*[\w.]*key\w*\[\s*\w+\s*%\s*len\(|\bzip\([^)]*\bcycle\(\s*\w*key|\^\s*\w*key\w*\.charCodeAt\(\s*\w+\s*%
bad:     out = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
good:    ct = Fernet(key).encrypt(data)
```

### AES-CBC-POA (padding oracle) (PyJs, P2)

```text
pattern: (?i)["'`][^"'`]*\b(invalid|bad|incorrect|wrong)\s+padding\b
bad:     return "Invalid padding", 400
good:    return "decryption failed", 400
```

### AES-CBC Tampering, One-time Pad Tampering (PyJs, P3, partial)

```text
pattern: \bMODE_(CBC|CTR|OFB|CFB)\b|["']aes-\d{3}-(cbc|ctr|ofb|cfb)["']
unless:  (?i)hmac
bad:     cipher = AES.new(key, AES.MODE_CBC, iv)
good:    cipher = AES.new(key, AES.MODE_GCM)
```

### SHA 1 (partial hash match) (PyJs, P2)

```text
pattern: \.(hex)?digest\(\)\s*(\[\s*:\s*\d+\s*\]\s*)?(==|!=)|(==|!=)\s*[\w.()]*\.(hex)?digest\(\)|\.digest\([^)]*\)\s*(\.slice\([^)]*\)\s*)?(===?|!==?)|(===?|!==?)\s*[\w.]*\.digest\(
unless:  compare_digest|timingSafeEqual
bad:     if hashlib.sha256(data).hexdigest()[:6] == target:
good:    if hmac.compare_digest(hmac.new(k, m, sha256).hexdigest(), sig):
```

### RSA Signatures (Py, P2)

```text
pattern: \bpow\(\s*[^,]+,\s*([\w.]*\.)?(e|d)\s*,\s*([\w.]*\.)?n\s*\)|\.(_encrypt|_decrypt)\(
bad:     sig = pow(m, d, n)
good:    sig = pkcs1_15.new(key).sign(h)
```

### RSA 2 (factoring n), DHKE (PyJs, P1)

```text
pattern: (RSA\.generate\(\s*|\bkey_size\s*=\s*|\bmodulusLength\s*:\s*)(512|768|1024)\b|\bpublic_exponent\s*=\s*(1|3)\b
bad:     key = RSA.generate(1024)
good:    key = RSA.generate(3072)
```

### TLS 1/2 (Trust) (Py, P1)

```text
pattern: \bssl\._create_unverified_context\b|\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b
bad:     ctx.verify_mode = ssl.CERT_NONE
good:    ctx = ssl.create_default_context()
```

### Access Control level4/5 (SETUID) (Script, P1)

```text
pattern: \bchmod\s+(-[A-Za-z]+\s+)*([ugoa]*[ua][ugoa]*\+[rwxXt]*s|\+[rwxXt]*s|0?[46][0-7]{3})\b
bad:     RUN chmod u+s /usr/bin/find
good:    chmod 755 /challenge/run
```

### Access Control level4/5 (SETUID) (Py, P1)

```text
pattern: \bos\.(chmod|fchmod)\([^)]*(\b0o[46][0-7]{3}\b|S_ISUID)
bad:     os.chmod(path, 0o4755)
good:    os.chmod(path, 0o755)
```

### Privilege escalation (Access Control) (Any, P2)

```text
pattern: NOPASSWD:\s*ALL\b
bad:     RUN echo "dev ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
good:    RUN echo "dev ALL=(root) NOPASSWD: /usr/bin/apt-get update" > /etc/sudoers.d/dev
```

### Access Control level1-3 (permission bits) (Script, P2)

```text
pattern: \bchmod\s+(-[A-Za-z]+\s+)*(0?[0-7]?[0-7][0-7][2367]\b|[ugoa]*[oa][ugoa]*\+[rwxX]*w)|\bumask\s+0+\s*$
unless:  \bchmod\s+(-[A-Za-z]+\s+)*0?[01]?777\b
bad:     chmod 666 /var/run/app.sock
good:    chmod 644 config.ini
```

### Access Control level1-3 (permission bits) (Py, P2)

```text
pattern: \bos\.(chmod|fchmod)\([^)]*\b0o[0-7]?[0-7][0-7][2367]\b|\bos\.umask\(\s*0(o0+)?\s*\)
unless:  0o[01]?777\b
bad:     os.chmod(sock, 0o666)
good:    os.chmod(sock, 0o660)
```

### Access Control (SETUID), Privilege Escalation (C, P1)

```text
pattern: ^\s*(setuid|setgid|seteuid|setegid|setresuid|setresgid|setreuid|setregid)\([^;]*\)\s*;
bad:         setuid(getuid());
good:        if (setuid(getuid()) != 0) abort();
```

### Access Control (least privilege) (Script, P3, partial)

```text
pattern: ^\s*USER\s+(root|0)(:\S+)?\s*$
bad:     USER root
good:    USER app
```

### Race Conditions (filesystem) (Py, Js, C, P2)

```text
pattern: \b(open|fopen|creat|openSync|writeFile|writeFileSync|createWriteStream)\(\s*f?["'`]/tmp/
bad:     with open("/tmp/flag_copy", "w") as f:
good:    with tempfile.NamedTemporaryFile() as f:
```

### Race Conditions (filesystem TOCTOU) (C, P2)

```text
pattern: \baccess\([^)]*\b[RWXF]_OK\b
bad:     if (access(path, R_OK) == 0) {
good:    fd = open(path, O_RDONLY | O_NOFOLLOW);
```

### Your First Overflow, Bounds Breaker (C, P1)

```text
pattern: \b(v?f|v?s)?scanf\s*\([^;]*"[^"]*%(\[[^\]]*\]|l?s)
bad:     scanf("%s", buf);
good:    scanf("%31s", buf);
```

### Your First Overflow (stack buffer overflow) (C, P1)

```text
pattern: \b(vsprintf|wcscpy|wcscat|stpcpy)\s*\(
bad:     vsprintf(buf, fmt, ap);
good:    vsnprintf(buf, sizeof buf, fmt, ap);
```

### Precision, Bounds Breaker (C, P2)

```text
pattern: \b(strncpy|strncat|memcpy|memmove)\([^;]*,\s*strlen\(|\bstrncat\([^;]*,\s*sizeof\b
bad:     strncpy(dst, src, strlen(src));
good:    strncpy(dst, src, sizeof(dst) - 1);
```

### Program Security (stack corruption) (C, P2)

```text
pattern: \balloca\(\s*[^)0-9\s]|\b(char|int|unsigned\s+char|u?int(8|16|32|64)_t)\s+\w+\[\s*[a-z_][a-z0-9_]*\s*\]\s*;
bad:     char *p = alloca(len);
good:    char buf[64];
```

### Casting Catastrophe (integer overflow) (C, P3, partial)

```text
pattern: \b(malloc|realloc)\([^;]*\b\w+\s*\*\s*\w+
bad:     p = malloc(count * size);
good:    p = calloc(count, size);
```

### Stack Summoning (free() on a stack pointer) (C, P1)

```text
pattern: \bfree\(\s*&
bad:     free(&local_buf);
good:    free(buf);
```

### Use After Free (Freebie, Freebin Feint) (C, P3, partial)

```text
pattern: \bfree\(\s*[\w.>-]+\s*\)\s*;
unless:  =\s*NULL\b
bad:     free(node);
good:    free(node); node = NULL;
```

### Basic Shellcode, Hijack to (Mapped) Shellcode (Any, P1)

```text
pattern: PROT_WRITE[^;]*PROT_EXEC|PROT_EXEC[^;]*PROT_WRITE|\bmprotect\([^;]*,\s*7\s*\)|PAGE_EXECUTE_READWRITE
bad:     void *sc = mmap(0, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
good:    mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
```

### PIEs, Loop Lunacy, Canary Conundrum (mitigations) (Any, P2)

```text
pattern: -fno-stack-protector\b|-z\s*execstack\b|-Wl,-z,execstack\b|\s-no-pie\b|\s-fno-pie\b|-z\s*norelro\b|-Wl,-z,norelro\b|-D_FORTIFY_SOURCE=0\b|-U_FORTIFY_SOURCE\b
bad:     CFLAGS += -fno-stack-protector -z execstack -no-pie
good:    CFLAGS += -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now
```

### Return to YanLand (ASLR off), PIEs (Any, P2)

```text
pattern: (echo|printf)\s+0\s*>\s*/proc/sys/kernel/randomize_va_space|kernel\.randomize_va_space\s*=\s*0\b|\bsetarch\b.*\s(-R|--addr-no-randomize)\b|\bADDR_NO_RANDOMIZE\b
bad:     echo 0 > /proc/sys/kernel/randomize_va_space
good:    sysctl -w kernel.randomize_va_space=2
```

### Format String Exploits (C, P1)

```text
pattern: \b(fprintf|dprintf|syslog)\(\s*[^,]+,\s*[^"\s][^,)]*\)\s*;|\bsnprintf\(\s*[^,]+,\s*[^,]+,\s*[^"\s][^,)]*\)\s*;
unless:  \b(_|gettext|N_)\(
bad:     fprintf(stderr, msg);
good:    fprintf(stderr, "%s", msg);
```

### Format String Exploits (shell analogue) (Script, P3)

```text
pattern: \bprintf\s+(-v\s+\w+\s+)?["']?\$
bad:     printf "$MSG\n"
good:    printf '%s\n' "$MSG"
```

### Format String Exploits (Python analogue) (Py, P2)

```text
pattern: request\.(args|form|values|json|cookies|headers)(\.get\([^)]*\)|\[[^\]]*\])\s*\.format(_map)?\(
bad:     msg = request.args.get("greeting").format(user=current_user)
good:    msg = "Hello {name}".format(name=request.args.get("name"))
```

### seccomp-* challenges (Any, P2)

```text
pattern: \bseccomp_init\(\s*SCMP_ACT_ALLOW\s*\)|\bSyscallFilter\(\s*(defaction\s*=\s*)?ALLOW\b
bad:     ctx = seccomp_init(SCMP_ACT_ALLOW);
good:    ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
```

### chroot-escape-basic, chroot-proper (Any, P3, partial)

```text
pattern: \b(os\.)?chroot\(
unless:  \bchdir\(
bad:     chroot(jail);
good:    if (chroot(jail) != 0 || chdir("/") != 0) die();
```

### mount-namespace, mount-bindmount, mount-cleanup (Any, P1)

```text
pattern: --privileged\b|--cap-add[= ](ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH)\b|--security-opt[= ](seccomp|apparmor)[=:]unconfined|/var/run/docker\.sock|--pid[= ]host\b|\s-v\s+/:/|^\s*privileged:\s*true\b|^\s*hostPID:\s*true\b|^\s*allowPrivilegeEscalation:\s*true\b|^\s*-\s*SYS_ADMIN\s*$|seccomp:unconfined
bad:     docker run --privileged -v /var/run/docker.sock:/var/run/docker.sock img
good:    docker run --cap-drop=ALL --security-opt no-new-privileges img
```

### process-isolation (sandbox escape) (Js, P1)

```text
pattern: \bvm\.(runInNewContext|runInContext|runInThisContext|compileFunction)\(|\bnew\s+vm\.Script\(|require\(\s*["']vm2["']\s*\)|\bfrom\s+["']vm2["']
unless:  \bvm\.\w+\(\s*["'`][^"'`$]*["'`]\s*[,)]
bad:     const r = vm.runInNewContext(userCode, sandbox);
good:    const worker = new Worker("./sandboxed.js");
```

### Kernel Security level6-12 (buggy device) (C, P3, partial)

```text
pattern: \bcopy_(from|to)_user\(
unless:  \bsizeof\b
bad:     if (copy_from_user(kbuf, ubuf, len)) return -EFAULT;
good:    if (copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
```

### Pondering PATH (Script, P2)

```text
pattern: \b(LD_LIBRARY_)?PATH[=\s]["']?(\.?:|[^"'\s#]*:(\.?["']?(\s|$)|:|\.:))
bad:     export PATH=.:$PATH
good:    export PATH="/usr/local/bin:$PATH"
```

### Daring Destruction (Script, P2)

```text
pattern: \brm\s+(-[A-Za-z]+\s+)*-[A-Za-z]*[rR][A-Za-z]*\s+(-[A-Za-z]+\s+)*["']?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?["']?/
unless:  :\?
bad:     rm -rf "$BUILD_DIR/"*
good:    rm -rf "${BUILD_DIR:?}/"*
```

### File Globbing (Script, P3, partial)

```text
pattern: \b(rm|chmod|chown|tar|cp|mv)\s+[^|;&#]*\s\*(\s|$)
unless:  \s--\s
bad:     rm -f *
good:    rm -f -- *
```

## 4. Test result

Script: `/tmp/pwnc/test_rules.py` (outside the repo). It checks every rule twice, with Python `re` and with ripgrep 14.1 (built on the Rust `regex` crate dewtrap uses), and applies `unless` the way `scan.rs` does. Result: **60 rules, 306 lines (every bad and good line), 0 failures in both engines.** No look-around or backreferences are used.

**Gap found in shipped rules.** INJ-001 and INJ-002 use `[^"']*` inside the SQL string, so a quote in the SQL stops the match. That is the most common SQLi shape, and the one SQLi 1/2 describe (injecting into a quoted value mid-query):

```text
INJ-001 misses: db.execute(f"SELECT * FROM users WHERE username = '{username}'")
INJ-002 misses: db.query("SELECT * FROM users WHERE name = '" + name + "'")
```

The fix is one alternation per delimiter (`f"[^"]*...` | `f'[^']*...`), the same way the SQL-string-in-variable regex above does it.

## 5. What static line rules cannot catch

- **Exploit techniques** (ROP, stack pivots, heap feng shui, tcache poisoning, FILE struct and vtable hijacks, GOT overwrites, KASLR bypass). They build on a bug that already exists. The scanner can only flag the bug (overflow, format string, UAF) or the lack of mitigations (build flags, ASLR off, RWX).

- **Lifetime and aliasing bugs** (use-after-free, double free, overlapping chunks). They span several statements and paths. The `free` rule above sees only one line, so it is opt-in.

- **Length checks** (Bounds Breaker, Casting Catastrophe, kernel `copy_from_user`). A regex cannot tell whether `len` was checked three lines up, or whether an `int` is signed.

- **Races beyond the filesystem** (threads, signals, multiple connections, kernel races). Shared state needs whole-program analysis.

- **Authorization and identity logic** (Auth Bypass, CSRF chains, IDOR). Only the source of the value is visible, not whether it decides access. That is why those rows are partial.

- **Network and host configuration** (ARP, UDP spoofing, firewall rules, DoS, scanning) and **policy** (MAC models, which seccomp syscalls are safe). There is no application code to match.

- **Side channels** (microarchitecture, timing) beyond the visible `==` on digests.

