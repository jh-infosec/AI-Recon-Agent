#!/bin/sh
# foothold.sh: what a normal user on this Linux box can see and change.
#
# Run it yourself, on a machine you are allowed to test and already have a
# shell on. From your own machine, so nothing is saved on the target:
#
#   ssh user@TARGET 'sh -s' < foothold.sh > logs/box.txt
#   python privesc.py logs/box.txt
#
# It only reads. It writes no file, changes nothing, runs nothing as another
# user and contacts nothing. Passwords, hashes and keys are never printed, only
# where they are. It does leave traces: `sudo -n -l` is written to the auth log.
#
# Everything is inside main(), so half a download does nothing, and commands
# cannot swallow the script when it arrives on standard input.

VERSION=1
LC_ALL=C; export LC_ALL
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin
MYPATH=${PATH%:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin}
set -f
umask 077

# Not echo: dash turns a backslash-n in a file name into a new line.
say() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# Every line that leaves here starts with its section name, so text inside a
# file on the target cannot pass itself off as another section.
tag() { awk -v t="$1" '{ gsub(/[\001-\010\013-\037\177]/, "?"); print t "|" substr($0, 1, 600); n++ } n >= 1500 { print "CUT|" t; exit }'; }
begin() { say "BEGIN|$1"; }
finish() { say "DONE|$1"; }

limit() {   # limit SECONDS COMMAND...: says so when it runs out of time
    s=$1; shift
    if have timeout; then
        timeout "$s" "$@" 2>/dev/null; r=$?
        [ $r -eq 124 ] || [ $r -eq 143 ] && say "TIMEOUT|$1 after ${s}s" >&3
        return 0
    fi
    "$@" 2>/dev/null
    return 0
}

# Print the line up to a password-looking part and hide the rest of it. Done
# again on what is left until nothing matches, because one line can hold two.
hide() {
    awk 'function find(l) {
        if (match(l, /(passw(or)?d|passphrase|passwd|pwd|pass|secret|token|api_?key|access_?key|credentials?)[]a-z0-9_"\047]*[ \t]*(=>|[=:,>])[ \t]*["\047]?/) && RSTART + RLENGTH <= length(l)) return RSTART + RLENGTH
        if (match(l, /(sshpass[ \t]+-p|(^|[ \t])--?pass(word|wd)?|identified[ \t]+by|chpasswd|requirepass|htpasswd[ \t]+-[a-z]*b[a-z]*)[ \t]*["\047]?/) && RSTART + RLENGTH <= length(l)) return RSTART + RLENGTH
        if (match(l, /(mysql|mysqldump|mysqladmin|mariadb)([ \t].*)?[ \t]-p[^ \t]/) && RSTART + RLENGTH - 1 <= length(l)) return RSTART + RLENGTH - 1
        if (match(l, /(curl|wget)[ \t].*(-u|--user)[ \t]*[^ \t:]+:/) && RSTART + RLENGTH <= length(l)) return RSTART + RLENGTH
        if (match(l, /(smbclient|rpcclient|smbmap|crackmapexec|netexec|nxc|mount|rdesktop|xfreerdp3?|wmiexec|psexec)[^|;]*(%|\/p:|[ \t]-p[ \t]*)["\047]?[^ \t]/) && RSTART + RLENGTH - 1 <= length(l)) return RSTART + RLENGTH - 1
        if (match(l, /(redis-cli[^|;]*[ \t]-a|ldap[a-z]+[^|;]*[ \t]-w|evil-winrm[^|;]*[ \t]-p|openssl[^|;]*pass:|authorization:[ \t]*(basic|bearer))[ \t]*["\047]?/) && RSTART + RLENGTH <= length(l)) return RSTART + RLENGTH
        if (match(l, /:\/\/[^\/ \t:@]+:[^@ \t]/) && RSTART + RLENGTH - 1 <= length(l)) return RSTART + RLENGTH - 1
        if (match(l, /(echo|printf)[ \t]+[^|]*\|[ \t]*(sudo[ \t]+-s|su([ \t]|$))/) && RSTART + 5 <= length(l)) return RSTART + 5
        return 0 }
    {
        cut = 0; l = tolower($0)
        gsub(/nopasswd/, "nopxsswd", l); gsub(/pwd=\//, "pxd=/", l)     # sudo rules and the current folder
        while (c = find(l)) { cut = c; l = substr(l, 1, c - 1) }
        if (cut) $0 = substr($0, 1, cut - 1) "[hidden, " (length($0) - cut + 1) " characters]"
        print }'
}
secrets() { hide | grep -F '[hidden, '; }

# can WHY PATH: say how this user could change what PATH runs, if they can.
can() {
    p=$2; o=
    case $p in /*) ;; *) return ;; esac
    case $p in /dev/*|/proc/*|/sys/*|*'*'*|*'?'*|*%*|*'$'*) return ;; esac
    if [ -e "$p" ]; then
        o=$(stat -Lc '%U' "$p" 2>/dev/null)
        if [ -w "$p" ]; then
            if [ -d "$p" ]; then say "WRITE|$1|folder|$o|$p"; else say "WRITE|$1|file|$o|$p"; fi
        fi
        d=${p%/*}
        while [ -n "$d" ]; do
            [ -w "$d" ] && [ ! -k "$d" ] && say "WRITE|$1|parent|$(stat -Lc '%U' "$d" 2>/dev/null)|$d ($p)"
            d=${d%/*}
        done
    else
        d=${p%/*}
        while [ -n "$d" ] && [ ! -e "$d" ]; do d=${d%/*}; done
        [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] && say "WRITE|$1|missing|$(stat -Lc '%U' "$d" 2>/dev/null)|$p"
    fi
}
paths_in() { tr -s ' \t"'\''=;|&<>(){}`,!' '\n' | grep '^/' | sort -u; }
check_paths() { while IFS= read -r x; do can "$1" "$x"; done; }

files_in() {   # the plain files directly in a folder
    [ -r "$1" ] && find "$1/" -maxdepth 1 \( -type f -o -type l \) 2>/dev/null | sort
}

s_system() {
    id | tag ID
    say "HOST|$(uname -n)"; say "KERNEL|$(uname -srvm)"
    grep -E '^(PRETTY_NAME|ID|VERSION_ID)=' /etc/os-release | tag OS
    [ -e /.dockerenv ] || [ -e /run/.containerenv ] && say "CONTAINER|marker file"
    grep -Eq 'docker|lxc|kubepods|containerd' /proc/1/cgroup 2>/dev/null && say "CONTAINER|control group"
    have sudo && sudo -V 2>/dev/null | head -1 | tag VERSION
    have pkexec && pkexec --version 2>/dev/null | head -1 | tag VERSION
    have dpkg-query && dpkg-query -W -f '${db:Status-Abbrev}${Package} ${Version}\n' sudo sudo-rs polkitd policykit-1 pkexec libc6 screen anacron 2>/dev/null | sed -n 's/^.i.//p' | tag PACKAGE
    for f in /tmp/anacron-*; do [ -f "$f" ] && ls -ld "$f" 2>/dev/null | tag ANACRON; done
    have rpm && rpm -q sudo polkit glibc screen 2>/dev/null | grep -v 'not installed' | tag PACKAGE
    grep -v '^cgroup' /proc/mounts | awk '{print $2 "|" $3 "|" $4}' | tag MOUNT
}

s_accounts() {
    awk -F: 'NF >= 7 { s = $2 == "" ? "empty" : ($2 == "x" || $2 ~ /^[*!]/ ? "x" : "hash"); print $1 "|" $3 "|" $4 "|" s "|" $6 "|" $7 }' /etc/passwd | tag USER
    awk -F: '$4 != "" { print $1 "|" $4 }' /etc/group | tag GROUP
}

s_sudo() {
    if ! have sudo; then say "SUDOSTATE|not installed"
    else
        out=$(limit 15 sudo -n -l)
        if [ -n "$out" ]; then
            say "SUDOSTATE|listed"
            say "$out" | tag SUDO
            say "$out" | sed -n '/may run/,$p' | paths_in | check_paths sudo
        else say "SUDOSTATE|needs a password, or sudo refused"
        fi
    fi
    for f in /etc/doas.conf /usr/local/etc/doas.conf; do [ -r $f ] && grep -v '^#' $f | tag DOAS; done
}

s_suid() {
    limit 120 find / \( -path /proc -o -path /sys \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -exec stat -c '%a|%U|%G|%n' {} + | tag SUID
    if have getcap; then limit 60 getcap -r / | tag CAP; say "CAPSTATE|checked"; else say "CAPSTATE|getcap is not installed"; fi
}

WORDS='service|systemctl|cat|ls|id|ps|cp|mv|tar|curl|wget|date|whoami|uname|df|du|netstat|ifconfig|ip|ping|python3?|perl|bash|sh|chown|chmod|gzip|zip|mail|sendmail|nginx|apache2ctl|mysql|mysqldump|cut|head|tail|grep|find|echo|touch|rm|clear|fdisk|lsblk|who|last|docker|git|make|gcc|openssl|scp|ssh|rsync|useradd|passwd'
COPIES='bash dash sh find vim.basic vim.tiny nano less more cp mv dd tar python3 perl awk gawk mawk sed env nice timeout php ruby node nmap rsync tee cat base64 xxd'

# The words a home-made SUID program holds, so a command called without its
# full path can be seen. Programs that belong to a package are left out.
s_suidstrings() {
    find /usr/local /opt /srv /home /var /usr/bin /usr/sbin -xdev -type f -perm -4000 -user 0 -size -40960 2>/dev/null | while IFS= read -r f; do
        [ -r "$f" ] || continue
        if have dpkg-query; then dpkg-query -S "$f" >/dev/null 2>&1 && continue
            case $f in /usr/*) dpkg-query -S "${f#/usr}" >/dev/null 2>&1 && continue ;; esac
        fi
        for b in $COPIES; do q=$(command -v "$b" 2>/dev/null) && cmp -s "$q" "$f" && say "SUIDCOPY|$f|$b" >&3 && break; done
        tr -c '[:print:]' '\n' < "$f" | grep -E "^($WORDS)( |\$)" | grep -Ev '%|^.{120}|^(ip|id|at|sh|cp|mv|rm|df|du|ps)$|^(find|cut|date|touch|make|echo|last|who|head|tail|mail|clear) [a-z]+' | sort -u | head -20 | awk -v f="$f" '{ print f "|" $0 }' | hide
    done | tag SUIDTEXT
}

s_cron() {
    for f in /etc/crontab /etc/anacrontab $(files_in /etc/cron.d) $(files_in /var/spool/cron/crontabs) $(files_in /var/spool/cron); do
        [ -r "$f" ] || continue
        grep -Ev '^[ \t]*(#|$)' "$f" | hide | awk -v f="$f" '{ print f "|" $0 }' | tag CRON
        can cron "$f"
        grep -Ev '^[ \t]*(#|$)' "$f" | grep -v '^[A-Z_]*=' | paths_in | check_paths cron
        cronpath=$(sed -n 's/^PATH=//p' "$f" | tail -1)
        say "$cronpath" | tr ':' '\n' | check_paths cronpath
    done
    for d in hourly daily weekly monthly; do
        files_in /etc/cron.$d | grep -v placeholder | check_paths cron
        can cron /etc/cron.$d
    done
    can cron /etc/cron.d; can cron /var/spool/cron/crontabs
    # What the scripts that cron starts do themselves.
    { for f in /etc/crontab $(files_in /etc/cron.d); do grep -Ev '^[ \t]*(#|$)|^[A-Z_]*=' "$f" 2>/dev/null; done
      for d in hourly daily weekly monthly; do files_in /etc/cron.$d; done; } | paths_in | script_lines
}

# The lines of root's scripts that name a file or use a wildcard.
script_lines() {
    while IFS= read -r s; do
        [ -f "$s" ] && [ -r "$s" ] || continue
        case $(head -c 2 "$s" 2>/dev/null) in '#!') ;; *) case $s in *.sh|*.py|*.pl|*.rb) ;; *) continue ;; esac ;; esac
        grep -nEv '^[ \t]*(#[^!]|#$|$)' "$s" | head -300 | hide | awk -v f="$s" '{ print f "|" $0 }' | tag SCRIPT
        grep -Ev '^[ \t]*(#[^!]|#$|$)' "$s" | head -300 | paths_in | check_paths "script $s"
    done
}

s_systemd() {
    dirs=; for d in /etc/systemd/system /usr/local/lib/systemd/system /run/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
        [ -d $d ] || continue
        [ $d = /lib/systemd/system ] && [ -L /lib ] && continue
        dirs="$dirs $d"; can unit $d
    done
    [ -n "$dirs" ] || return
    find $dirs -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.conf' \) 2>/dev/null | sort -u | while IFS= read -r f; do
        [ -w "$f" ] && say "WRITE|unit|file|$(stat -Lc '%U' "$f" 2>/dev/null)|$f"
        d=${f%/*}; case " $dirs " in *" $d "*) ;; *) can unit "$d" ;; esac
    done
    # One pass over every unit: file, the account it runs as, the command.
    find $dirs -type f -name '*.service' -exec awk 'FNR == 1 && file { out() } FNR == 1 { file = FILENAME; user = "root"; n = 0 }
        /^User=/ { user = substr($0, 6) } /^DynamicUser=(yes|true|1)/ { user = "(dynamic)" }
        /^(Exec[A-Za-z]*|EnvironmentFile|WorkingDirectory)=/ { ex[++n] = $0 }
        /^Environment=/ { ex[++n] = $0 }
        function out(  i) { for (i = 1; i <= n; i++) print file "|" user "|" ex[i] }
        END { if (file) out() }' {} + 2>/dev/null | hide | tag UNIT
    find $dirs -type f -name '*.service' -exec grep -h '^Exec' {} + 2>/dev/null | sed 's/^Exec[A-Za-z]*=[-+!@:]*/ /' | paths_in | check_paths service
    # Scripts started by units an administrator added, not the packaged ones.
    find /etc/systemd/system /usr/local/lib/systemd/system -type f -name '*.service' -exec grep -h '^Exec' {} + 2>/dev/null | sed 's/^Exec[A-Za-z]*=[-+!@:]*/ /' | paths_in | script_lines
}

s_files() {
    for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d /etc/environment /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/pam.d /etc/security /etc/update-motd.d /etc/logrotate.d /etc/init.d /etc/rc.local /etc/ssh/sshd_config /etc/exports /etc/doas.conf /etc/polkit-1/rules.d /etc/apt/apt.conf.d /etc/apt/sources.list /etc/apt/sources.list.d /etc/udev/rules.d /etc/modprobe.d /etc/hosts /etc/fstab /root /root/.ssh /root/.ssh/authorized_keys /boot; do
        [ -e $f ] || continue
        [ -w $f ] && say "WRITE|system|$([ -d $f ] && echo folder || echo file)|$(stat -Lc '%U' $f 2>/dev/null)|$f"
        [ -d $f ] && files_in $f | while IFS= read -r x; do [ -w "$x" ] && say "WRITE|system|file|$(stat -Lc '%U' "$x" 2>/dev/null)|$x"; done
    done
    can preload /etc/ld.so.preload
    for f in /etc/shadow /etc/gshadow /etc/sudoers /root /root/.ssh /etc/security/opasswd; do [ -e $f ] && [ -r $f ] && say "READ|$f"; done
    cat /etc/ld.so.conf /etc/ld.so.conf.d/x $(files_in /etc/ld.so.conf.d) 2>/dev/null | grep '^/' | check_paths library
    say "$MYPATH" | tr ':' '\n' | tag PATHDIR
    say /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin | tr ':' '\n' | check_paths rootpath
    for p in python3 python2 python; do have $p && $p -c 'import sys; print("\n".join(p for p in sys.path if p))' 2>/dev/null; done | sort -u | grep -v "^$HOME/" | check_paths pythonpath
    for s in /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock /run/crio/crio.sock /var/lib/lxd/unix.socket /var/snap/lxd/common/lxd/unix.socket /run/incus/unix.socket /var/lib/incus/unix.socket; do
        [ -S $s ] && [ -w $s ] && say "SOCKET|$s"
    done
    # Terminal sessions of other users that this one can join.
    find /tmp /run /var/run -maxdepth 4 -type s \( -path '*tmux*' -o -path '*screen*' \) ! -user "$(id -u)" 2>/dev/null | while IFS= read -r s; do [ -w "$s" ] && say "SESSION|$(stat -c '%U' "$s" 2>/dev/null)|$s"; done
    for b in /dev/sd? /dev/sd?? /dev/vd? /dev/vd?? /dev/nvme?n? /dev/nvme?n?p? /dev/dm-? /dev/mem; do set +f; for x in $b; do [ -b "$x" ] || [ "$x" = /dev/mem ] && [ -r "$x" ] && say "DISK|$x"; done; set -f; done
}

s_writable() {   # other people's files this user can change, wherever they are
    me=$(id -u)
    if find / -maxdepth 0 -writable >/dev/null 2>&1; then w='-writable'; else w='-perm -0002'; fi
    limit 90 find / \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp \) -prune -o ! -user "$me" \( -type f -o -type d ! -perm -1000 \) $w -exec stat -c '%a|%U|%G|%n' {} + | head -300 | tag WRITABLE
}

s_processes() {
    if ps -eo user:32,pid,args >/dev/null 2>&1; then ps -eo user:32,pid,args | awk -v me="$(id -un)" '$1 != me' | hide | tag PROC
    else ps -ef 2>/dev/null | hide | tag PROC; fi
    ps -eo user:32,args 2>/dev/null | awk '$1 == "root" { print $2, $3 }' | paths_in | check_paths process
    if have ss; then ss -Hlntu 2>/dev/null | awk '{ print $1 "|" $5 }' | tag LISTEN
    elif have netstat; then netstat -lntu 2>/dev/null | awk '/^(tcp|udp)/ { print $1 "|" $4 }' | tag LISTEN
    else say "LISTENSTATE|neither ss nor netstat is installed"; fi
}

s_shares() {
    [ -r /etc/exports ] && grep -Ev '^[ \t]*(#|$)' /etc/exports | tag EXPORT
    grep -Ev '^[ \t]*(#|$)' /etc/fstab 2>/dev/null | hide | tag FSTAB
    grep -o 'credentials=[^, \t]*' /etc/fstab 2>/dev/null | cut -d= -f2 | while IFS= read -r f; do [ -r "$f" ] && say "SECRETFILE|share password|$f"; done
}

# Library and test folders are full of example keys and passwords.
SKIP='-name node_modules -o -name vendor -o -name third_party -o -name .git -o -name dist-packages -o -name site-packages -o -name testdata -o -name test -o -name tests -o -name fixtures -o -name share -o -name man -o -name include'

s_secrets() {
    me=$(id -u)
    cut -d: -f6 /etc/passwd | sort -u | grep -Ev '^/(|bin|sbin|dev|proc|usr/.*|nonexistent|var/(run|spool|cache|lib|mail|backups).*|run/.*)$' | while IFS= read -r h; do
        [ -d "$h" ] || continue
        o=$(stat -Lc '%u' "$h" 2>/dev/null)
        [ "$o" != "$me" ] && [ -r "$h" ] && [ -x "$h" ] && say "HOMEOPEN|$h"
        [ "$o" != "$me" ] && for f in "$h/.ssh" "$h/.ssh/authorized_keys" "$h/.bashrc" "$h/.profile" "$h/.bash_profile"; do can home "$f"; done
        for f in .bash_history .zsh_history .mysql_history .psql_history .python_history .viminfo .bashrc .profile .bash_aliases; do
            [ -r "$h/$f" ] && [ -f "$h/$f" ] && grep -n '' "$h/$f" 2>/dev/null | secrets | head -20 | awk -v f="$h/$f" '{ print f "|" $0 }' | tag SECRET
        done
        for f in .git-credentials .my.cnf .pgpass .netrc .aws/credentials .docker/config.json .kube/config .config/gh/hosts.yml .vnc/passwd; do [ -r "$h/$f" ] && [ -f "$h/$f" ] && say "SECRETFILE|saved login|$h/$f"; done
    done
    set --; for d in /home /root /etc /opt /srv /var/backups /var/www /var/tmp /tmp /mnt /media /usr/local /backup /backups /data /var/lib/tomcat9 /var/spool/mail; do [ -d $d ] && set -- "$@" $d; done
    limit 60 find "$@" \( $SKIP \) -prune -o -type f -size -64 -exec grep -lE -e '^-----BEGIN [A-Z ]*PRIVATE KEY-----' {} + | head -60 | while IFS= read -r f; do
        e=no; grep -qE 'ENCRYPTED|bcrypt' "$f" 2>/dev/null && e=yes
        if [ $e = no ] && head -2 "$f" 2>/dev/null | grep -q OPENSSH; then sed '1d;$d' "$f" 2>/dev/null | tr -d '\n' | cut -c1-80 | grep -q 'YmNyeXB0\|JjcnlwdA\|iY3J5cH' && e=yes; fi
        say "KEY|$(stat -c '%U' "$f" 2>/dev/null)|$e|$f"
    done
    limit 40 find "$@" \( $SKIP \) -prune -o -type f \( -name shadow -o -name 'shadow[-~_.]*' -o -name '*shadow*.bak' -o -name '*.kdbx' -o -name '*.kdb' -o -name '*.keytab' -o -name 'krb5cc_*' -o -name '*.p12' -o -name '*.pfx' -o -name '*.ovpn' -o -name 'unattend*.xml' -o -name '.htpasswd' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.zip' -o -name '*.sql' -o -name '*.sql.gz' -o -name '*.bak' -o -name '*.old' \) -print | head -200 | while IFS= read -r f; do
        [ -r "$f" ] || continue
        k=backup; case ${f##*/} in shadow|shadow[-~_.]*|*[-_.]shadow.bak) k='password hashes' ;; *.kdb*) k='password database' ;; *.keytab|krb5cc_*) k='Kerberos ticket' ;; *.p12|*.pfx) k='certificate with key' ;; *.ovpn) k='VPN profile' ;; .htpasswd) k='web password hashes' ;; unattend*) k='setup file' ;; esac
        # Named like a hash file: only if it looks like one, or is compressed.
        [ "$k" = 'password hashes' ] && case $f in *.gz|*.xz|*.bz2|*.zip) ;; *) grep -qE '^[^: ]+:[^: ]*:[0-9]*:' "$f" 2>/dev/null || continue ;; esac
        [ "$k" = backup ] && case $f in /etc/*passwd*|/etc/*group*|/etc/*sudo*|/etc/*back*) ;; /etc/*) continue ;; esac
        say "SECRETFILE|$k|$f"
    done
    # Settings files with a password in them: which file and line, not the value.
    limit 90 find "$@" \( $SKIP \) -prune -o -type f -size -400 \( -name '*.conf' -o -name '*.cnf' -o -name '*.cfg' -o -name '*.config' -o -name '*.ini' -o -name '*.php' -o -name '*.env' -o -name '.env*' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' -o -name '*.xml' -o -name '*.properties' -o -name '*.py' -o -name '*.sh' -o -name '*.rb' -o -name '*.pl' -o -name '*.js' -o -name '*.txt' -o -name '*.md' -o -name '*.inc' -o -name '*.bak' -o -name '*.old' -o -name '*.service' -o -name '*.sql' -o -name '*.log' \) -exec grep -HniE '(passw(or)?d|passphrase|pwd|secret|token|api_?key|access_?key)[a-z0-9_"'\'']*[]]?[ \t]*(=>|[=:,])[ \t]*["'\'']?[^ \t"'\'']|sshpass|identified by|://[^/ :@]+:[^@ ]+@' {} + | grep -Ev '^/etc/[^:]*:[0-9]+:[ \t]*[#;]|^/etc/nsswitch.conf:|^/etc/pam.d/' | head -600 | secrets | tag SECRET
    for v in $(env | cut -d= -f1); do case $v in *PASS*|*SECRET*|*TOKEN*|*KEY*|*PWD) case $v in PWD|OLDPWD) ;; *) say "SECRET|environment|$v=[hidden]" ;; esac ;; esac; done
}

main() {
    exec 3>&1
    say "FOOTHOLD|$VERSION|$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    for section in system accounts sudo suid suidstrings cron systemd files writable processes shares secrets; do
        begin $section; s_$section 2>/dev/null; finish $section
    done
    say "END|$VERSION"
}
main "$@" </dev/null
