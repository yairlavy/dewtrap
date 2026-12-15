#!/bin/sh
# Pipes sample hook input into each script and checks the exit code. Run: sh .claude/hooks/test-hooks.sh
dir=$(cd "$(dirname "$0")" && pwd)
fail=0
t() { # script, expected exit, stdin, label
  printf '%s' "$3" | sh "$dir/$1" >/dev/null 2>&1
  got=$?
  if [ "$got" = "$2" ]; then r=ok; else r=FAIL; fail=1; fi
  printf '%-4s %-18s want %s got %s  %s\n' "$r" "$1" "$2" "$got" "$4"
}
edit() { printf '{"tool_name":"Edit","tool_input":{"file_path":"%s","old_string":"a","new_string":"b"}}' "$1"; }
bash() { printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$1"; }

t protect-files.sh 2 "$(edit tests/golden/findings.json)" "golden file"
t protect-files.sh 2 "$(edit 'C:\\\\repo\\\\tests\\\\golden\\\\findings.txt')" "golden file, Windows path"
t protect-files.sh 2 '{"tool_name":"Edit"}' "unreadable input fails closed"
t protect-files.sh 0 "$(edit src/scan.rs)" "source file"
t protect-files.sh 0 "$(edit tests/report.rs)" "test source"

t guard-git.sh 2 "$(bash 'git push --force origin fix/x')" "force-push"
t guard-git.sh 2 "$(bash 'git push -f')" "force-push, short flag"
t guard-git.sh 2 "$(bash 'git push --force-with-lease origin fix/x')" "force-with-lease"
t guard-git.sh 2 "$(bash 'git push origin +fix/x')" "plus refspec"
t guard-git.sh 2 "$(bash 'git push origin main')" "push to main"
t guard-git.sh 2 "$(bash 'git -C /repo push origin HEAD:main')" "push HEAD:main"
t guard-git.sh 2 "$(bash 'git commit --no-verify -m x')" "--no-verify"
t guard-git.sh 2 "$(bash 'git tag -s v0.1.0 -m v0.1.0')" "release tag"
t guard-git.sh 2 "$(bash 'gh release create v0.1.0 dist/*')" "release"
t guard-git.sh 2 "$(bash 'curl https://github.com/o/r/security/secret-scanning/unblock-secret/abc')" "push-protection bypass"
t guard-git.sh 0 "$(bash 'git -c push.negotiate=true push -u origin fix/main-loop')" "normal push, branch name holds main"
t guard-git.sh 0 "$(bash 'git fetch && git checkout -B fix/x origin/main')" "branch from origin/main"
t guard-git.sh 0 "$(bash 'git tag --list')" "list tags"
t guard-git.sh 0 "$(bash 'cargo test --locked')" "cargo"
t guard-git.sh 0 "$(bash 'gh api repos/yairlavy/dewtrap/pulls -f title=x -f head=fix/x -f base=main')" "open a PR against main"

t format-rust.sh 0 "$(edit README.md)" "not Rust"
t format-rust.sh 0 "$(edit does/not/exist.rs)" "missing file"
t stop-fmt-check.sh 0 '{"stop_hook_active": true}' "second stop in a row"
t after-compact.sh 0 '{}' "prints reminders"
exit $fail
