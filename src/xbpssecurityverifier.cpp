#include "xbpssecurityverifier.h"

#include "xbpsrepoengine.h"

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QRegularExpression>
#include <QSet>

#include <zstd.h>

#include <cstddef>
#include <cstring>
#include <limits>

namespace
{
struct ScriptRule {
    XbpsSecuritySeverity severity;
    const char *ruleId;
    const char *title;
    QRegularExpression regex;
};

const QVector<ScriptRule> &scriptRules()
{
    static const QVector<ScriptRule> rules = {
        // 1. Destructive rm --no-preserve-root (explicitly requested & critical)
        {
            XbpsSecuritySeverity::Critical,
            "destructive-rm-no-preserve-root",
            "Destructive rm --no-preserve-root command",
            QRegularExpression(
                QStringLiteral(R"(\b(?:(?:sudo|doas|env)\s+)?(?:/(?:usr/)?bin/)?rm\b[^\n;|&]*--no-preserve-root\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 2. Destructive recursive rm targeting / or critical top-level OS directories (absolute or relative to root CWD)
        {
            XbpsSecuritySeverity::Critical,
            "destructive-rm-root-fs",
            "Destructive recursive removal of critical OS directory",
            QRegularExpression(
                QStringLiteral(
                    R"(\b(?:(?:sudo|doas|env)\s+)?(?:/(?:usr/)?bin/)?rm\b[^\n;|&]*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)[^\n;|&]*\s+(?:["']?\.?/(?:\*|etc|usr|bin|sbin|lib|lib64|boot|home|var|root|dev|proc|sys)?/?["']?)(?:\s|$|[;|&]))")),
        },
        // 3. Raw disk / block device destruction (mkfs, wipefs, dd to /dev/sd*|nvme*|vd*, shred /dev/)
        {
            XbpsSecuritySeverity::Critical,
            "destructive-disk-wipe",
            "Raw disk or block-device wipe command",
            QRegularExpression(
                QStringLiteral(
                    R"(\b(?:mkfs(?:\.[a-z0-9]+)?|wipefs)\b[^\n;|&]*/dev/|\bdd\b[^\n;|&]*\bof=/dev/(?:sd|nvme|vd|hd|xvd|mmcblk)[a-z0-9]*|\bshred\b[^\n;|&]*/dev/)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 4. Classic shell fork bomb
        {
            XbpsSecuritySeverity::Critical,
            "fork-bomb",
            "Fork bomb denial-of-service payload",
            QRegularExpression(QStringLiteral(R"(:\(\)\s*\{[^}]*:\s*\|\s*:[^}]*&\s*\}\s*;\s*:)"),
                               QRegularExpression::CaseInsensitiveOption),
        },
        // 5. Sudoers privilege escalation / NOPASSWD backdoor
        {
            XbpsSecuritySeverity::Critical,
            "sudoers-backdoor",
            "Suspicious sudoers NOPASSWD privilege escalation",
            QRegularExpression(
                QStringLiteral(
                    R"((?:NOPASSWD\s*:.*(?:\.?/etc/sudoers|sudoers\.d)|(?:\.?/etc/sudoers(?:\.d/\S*)?).*NOPASSWD|>>?\s*\.?/etc/sudoers(?:\.d/\S*)?))"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 6. Direct /etc/passwd or /etc/shadow tampering or root password wipe
        {
            XbpsSecuritySeverity::Critical,
            "auth-file-tampering",
            "Direct tampering with /etc/passwd, /etc/shadow, or root credentials",
            QRegularExpression(
                QStringLiteral(
                    R"((?:>>?\s*|tee\s+(?:-a\s+)?)\.?/etc/(?:passwd|shadow)\b|\bpasswd\s+(?:-d|--delete)\s+root\b|\bchpasswd\b|\buseradd\b[^\n;|&]*-o[^\n;|&]*-u\s*0\b|\buseradd\b[^\n;|&]*-u\s*0[^\n;|&]*-o\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 7. SSH authorized_keys or PermitRootLogin backdoor
        {
            XbpsSecuritySeverity::Critical,
            "ssh-backdoor",
            "Suspicious SSH backdoor (authorized_keys or root login modification)",
            QRegularExpression(
                QStringLiteral(
                    R"((?:>>?\s*|tee\s+(?:-a\s+)?)\S*authorized_keys\b|PermitRootLogin\s+yes\b|PermitEmptyPasswords\s+yes\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 8. Weakening permissions on critical OS files/directories
        {
            XbpsSecuritySeverity::Critical,
            "dangerous-system-chmod",
            "Dangerous world-writable or SUID chmod on critical system path",
            QRegularExpression(
                QStringLiteral(
                    R"(\bchmod\b[^\n;|&]*(?:\b(?:0?777|0?666|4777|4755|2777)\b|[ao]\+w|[ug]\+s|\+s)[^\n;|&]*\s+(?:\.?/etc/(?:passwd|shadow|sudoers)\b|\.?/etc/?(?:\s|$|[;|&])|\.?/bin/(?:sh|bash)\b|\.?/usr/bin/(?:sudo|su|sh|bash)\b|\.?/(?:\s|$|[;|&])))")),
        },
        // 9. Remote code execution via download piped to shell / eval
        {
            XbpsSecuritySeverity::Critical,
            "remote-code-exec-pipe",
            "Remote script download piped directly into shell execution",
            QRegularExpression(
                QStringLiteral(
                    R"(\b(?:curl|wget|fetch)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|da|z|a|k)?sh\b|\beval\s+["'`$]\(?[^\n]*\b(?:curl|wget|fetch)\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 10. Reverse shell payload
        {
            XbpsSecuritySeverity::Critical,
            "reverse-shell",
            "Reverse shell or unauthorized remote shell execution pattern",
            QRegularExpression(
                QStringLiteral(
                    R"(/dev/(?:tcp|udp)/[^\s;|&]+|\b(?:nc|ncat|netcat)\b[^\n;|&]*\s-e\s|\bsocat\b[^\n;|&]*\bexec:|\bbash\s+-i\s+>&|\bmkfifo\b[^\n]*\|\s*(?:ba|da)?sh\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 11. Obfuscated base64/hex payload piped to shell
        {
            XbpsSecuritySeverity::Critical,
            "obfuscated-shell-exec",
            "Obfuscated (base64/hex) payload piped into shell execution",
            QRegularExpression(
                QStringLiteral(
                    R"(\bbase64\b[^\n|]*(?:-d|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|da|z|a)?sh\b|\bxxd\b[^\n|]*-r\b[^\n|]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|da)?sh\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 12. Dynamic linker hijack (/etc/ld.so.preload)
        {
            XbpsSecuritySeverity::Critical,
            "ld-preload-hijack",
            "Suspicious write to /etc/ld.so.preload (dynamic linker hijack)",
            QRegularExpression(
                QStringLiteral(R"((?:>>?\s*|tee\s+(?:-a\s+)?)\.?/etc/ld\.so\.preload\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // 13. Disabling host firewall from inside a package script
        {
            XbpsSecuritySeverity::Critical,
            "firewall-disable",
            "Disabling host firewall rules inside package script",
            QRegularExpression(
                QStringLiteral(R"(\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b|\bufw\s+disable\b)"),
                QRegularExpression::CaseInsensitiveOption),
        },
        // --- Non-blocking Warnings ---
        {
            XbpsSecuritySeverity::Warning,
            "script-uses-sudo",
            "Install script invokes sudo (XBPS scripts already run as root)",
            QRegularExpression(QStringLiteral(R"((?:^|[;&|]\s*)sudo\s+\S)")),
        },
        {
            XbpsSecuritySeverity::Warning,
            "script-network-download",
            "Install script performs network download (curl/wget)",
            QRegularExpression(QStringLiteral(R"(\b(?:curl|wget)\b[^\n;|&]*https?://)"),
                               QRegularExpression::CaseInsensitiveOption),
        },
    };
    return rules;
}

QString stripShellComment(const QString &line)
{
    bool inSingle = false;
    bool inDouble = false;
    bool escaped = false;
    for (int i = 0; i < line.size(); ++i) {
        const QChar c = line.at(i);
        if (escaped) {
            escaped = false;
            continue;
        }
        if (c == QLatin1Char('\\') && !inSingle) {
            escaped = true;
            continue;
        }
        if (c == QLatin1Char('\'') && !inDouble) {
            inSingle = !inSingle;
            continue;
        }
        if (c == QLatin1Char('"') && !inSingle) {
            inDouble = !inDouble;
            continue;
        }
        if (c == QLatin1Char('#') && !inSingle && !inDouble) {
            if (i == 0 || line.at(i - 1).isSpace()) {
                return line.left(i);
            }
        }
    }
    return line;
}

bool isInterestingScriptPath(const QString &rawPath)
{
    QString p = rawPath;
    while (p.startsWith(QStringLiteral("./"))) {
        p = p.mid(2);
    }
    while (p.startsWith(QLatin1Char('/'))) {
        p = p.mid(1);
    }

    if (p == QLatin1String("INSTALL") || p == QLatin1String("REMOVE")) {
        return true;
    }
    if (p.startsWith(QStringLiteral("etc/sv/"))
        && (p.endsWith(QStringLiteral("/run")) || p.endsWith(QStringLiteral("/finish")))) {
        return true;
    }
    if (p.startsWith(QStringLiteral("etc/cron"))
        || p.startsWith(QStringLiteral("etc/profile.d/"))
        || p.startsWith(QStringLiteral("etc/sudoers"))
        || p.startsWith(QStringLiteral("usr/libexec/xbps-triggers/"))) {
        return true;
    }
    return false;
}

QString normalizeTarPath(const QString &raw)
{
    QString p = raw.trimmed();
    while (p.startsWith(QStringLiteral("./"))) {
        p = p.mid(2);
    }
    if (!p.startsWith(QLatin1Char('/'))) {
        p.prepend(QLatin1Char('/'));
    }
    return p;
}

bool isAllowedCoreAuthPackage(const QString &pkgName)
{
    static const QSet<QString> allowed = {
        QStringLiteral("sudo"),
        QStringLiteral("base-files"),
        QStringLiteral("shadow"),
        QStringLiteral("glibc"),
        QStringLiteral("musl"),
        QStringLiteral("opendoas"),
    };
    return allowed.contains(pkgName);
}

bool isKnownLegitSuidBinary(const QString &normPath)
{
    static const QSet<QString> allowedBaseNames = {
        QStringLiteral("sudo"),
        QStringLiteral("su"),
        QStringLiteral("doas"),
        QStringLiteral("passwd"),
        QStringLiteral("chfn"),
        QStringLiteral("chsh"),
        QStringLiteral("gpasswd"),
        QStringLiteral("newgrp"),
        QStringLiteral("mount"),
        QStringLiteral("umount"),
        QStringLiteral("pkexec"),
        QStringLiteral("polkit-agent-helper-1"),
        QStringLiteral("fusermount"),
        QStringLiteral("fusermount3"),
        QStringLiteral("unix_chkpwd"),
        QStringLiteral("dbus-daemon-launch-helper"),
        QStringLiteral("chrome-sandbox"),
        QStringLiteral("bwrap"),
        QStringLiteral("newuidmap"),
        QStringLiteral("newgidmap"),
        QStringLiteral("ping"),
        QStringLiteral("ping6"),
        QStringLiteral("Xorg.wrap"),
        QStringLiteral("ksu"),
        QStringLiteral("kcheckpass"),
        QStringLiteral("expiry"),
        QStringLiteral("chage"),
        QStringLiteral("crontab"),
        QStringLiteral("wall"),
        QStringLiteral("write"),
        QStringLiteral("ssh-keysign"),
    };
    return allowedBaseNames.contains(QFileInfo(normPath).fileName());
}

quint64 parseTarOctal(const char *field, int length)
{
    // Support GNU binary base-256 extension (high bit set on first byte).
    if (length > 0 && (static_cast<unsigned char>(field[0]) & 0x80) != 0) {
        quint64 value = 0;
        for (int i = 1; i < length; ++i) {
            value = (value << 8) | static_cast<unsigned char>(field[i]);
        }
        return value;
    }

    quint64 value = 0;
    int i = 0;
    while (i < length && (field[i] == ' ' || field[i] == '\0')) {
        ++i;
    }
    while (i < length && field[i] >= '0' && field[i] <= '7') {
        value = (value << 3) | static_cast<quint64>(field[i] - '0');
        ++i;
    }
    return value;
}

QString extractTarString(const char *field, int maxLen)
{
    int len = 0;
    while (len < maxLen && field[len] != '\0') {
        ++len;
    }
    return QString::fromUtf8(field, len);
}

bool isAllZeroBlock(const char *block)
{
    for (int i = 0; i < 512; ++i) {
        if (block[i] != '\0') {
            return false;
        }
    }
    return true;
}

// Parse PAX extended header records ("<len> <key>=<value>\n") for long path override.
QString parsePaxPath(const QByteArray &paxData)
{
    int pos = 0;
    while (pos < paxData.size()) {
        const int sp = paxData.indexOf(' ', pos);
        if (sp <= pos) {
            break;
        }
        bool ok = false;
        const int recLen = paxData.mid(pos, sp - pos).toInt(&ok);
        if (!ok || recLen <= 0 || pos + recLen > paxData.size()) {
            break;
        }
        const QByteArray body = paxData.mid(sp + 1, recLen - (sp - pos) - 1);
        const int eq = body.indexOf('=');
        if (eq > 0 && body.left(eq) == "path") {
            QByteArray val = body.mid(eq + 1);
            if (val.endsWith('\n')) {
                val.chop(1);
            }
            return QString::fromUtf8(val);
        }
        pos += recLen;
    }
    return {};
}

class ZstdStreamReader
{
public:
    explicit ZstdStreamReader(QFile &file)
        : m_file(file)
        , m_dstream(ZSTD_createDStream())
        , m_inBuf(64 * 1024, '\0')
        , m_outBuf(128 * 1024, '\0')
    {
        if (m_dstream) {
            ZSTD_initDStream(m_dstream);
        }
    }

    ~ZstdStreamReader()
    {
        if (m_dstream) {
            ZSTD_freeDStream(m_dstream);
        }
    }

    bool valid() const { return m_dstream != nullptr && !m_error; }
    QString errorString() const { return m_errorMsg; }

    // Reads exact `count` bytes into `dst` (or returns false on EOF/error).
    bool readExact(char *dst, qint64 count)
    {
        qint64 remaining = count;
        char *cursor = dst;
        while (remaining > 0) {
            if (m_outPos == m_outLen) {
                if (!pump()) {
                    return false;
                }
            }
            const qint64 avail = m_outLen - m_outPos;
            const qint64 take = qMin(avail, remaining);
            if (cursor) {
                std::memcpy(cursor, m_outBuf.constData() + m_outPos, static_cast<size_t>(take));
                cursor += take;
            }
            m_outPos += take;
            remaining -= take;
        }
        return true;
    }

    bool skipExact(qint64 count)
    {
        return readExact(nullptr, count);
    }

private:
    bool pump()
    {
        if (m_eof || m_error || !m_dstream) {
            return false;
        }

        while (true) {
            if (m_inPos == m_inLen) {
                const qint64 n = m_file.read(m_inBuf.data(), m_inBuf.size());
                if (n < 0) {
                    m_error = true;
                    m_errorMsg = QStringLiteral("Failed reading compressed archive stream.");
                    return false;
                }
                if (n == 0) {
                    if (!m_sawAnyInput || m_lastRc != 0) {
                        m_error = true;
                        m_errorMsg = QStringLiteral("Truncated or empty Zstandard archive stream.");
                    }
                    m_eof = true;
                    return false;
                }
                m_sawAnyInput = true;
                m_inPos = 0;
                m_inLen = static_cast<size_t>(n);
            }

            ZSTD_inBuffer input = {m_inBuf.constData(), m_inLen, m_inPos};
            ZSTD_outBuffer output = {m_outBuf.data(), static_cast<size_t>(m_outBuf.size()), 0};

            const size_t rc = ZSTD_decompressStream(m_dstream, &output, &input);
            m_inPos = input.pos;
            m_lastRc = rc;

            if (ZSTD_isError(rc)) {
                m_error = true;
                m_errorMsg = QStringLiteral("Zstandard decompression error: %1")
                                 .arg(QString::fromUtf8(ZSTD_getErrorName(rc)));
                return false;
            }

            if (output.pos > 0) {
                m_outPos = 0;
                m_outLen = static_cast<qint64>(output.pos);
                return true;
            }
        }
    }

    QFile &m_file;
    ZSTD_DStream *m_dstream = nullptr;
    QByteArray m_inBuf;
    QByteArray m_outBuf;
    size_t m_inPos = 0;
    size_t m_inLen = 0;
    qint64 m_outPos = 0;
    qint64 m_outLen = 0;
    bool m_eof = false;
    bool m_error = false;
    bool m_sawAnyInput = false;
    size_t m_lastRc = 1;
    QString m_errorMsg;
};

QString splitPkgNameFromPkgVer(const QString &pkgver)
{
    const int dash = pkgver.lastIndexOf(QLatin1Char('-'));
    return dash > 0 ? pkgver.left(dash) : pkgver;
}

QString locatePackageArchive(const XbpsInstallPreviewItem &item, const QString &cacheDir)
{
    QStringList searchDirs;
    if (!cacheDir.isEmpty()) {
        searchDirs.append(cacheDir);
    }
    if (!item.repoUrl.isEmpty()
        && !item.repoUrl.startsWith(QStringLiteral("http://"), Qt::CaseInsensitive)
        && !item.repoUrl.startsWith(QStringLiteral("https://"), Qt::CaseInsensitive)) {
        searchDirs.append(item.repoUrl);
    }

    for (const QString &dir : searchDirs) {
        if (!item.arch.isEmpty()) {
            const QString exact = dir + QLatin1Char('/') + item.pkgver + QLatin1Char('.') + item.arch
                + QStringLiteral(".xbps");
            if (QFileInfo::exists(exact)) {
                return exact;
            }
        }
        const QString noarch = dir + QLatin1Char('/') + item.pkgver + QStringLiteral(".noarch.xbps");
        if (QFileInfo::exists(noarch)) {
            return noarch;
        }
        QDir d(dir);
        const QStringList matches = d.entryList({item.pkgver + QStringLiteral(".*.xbps")}, QDir::Files);
        if (!matches.isEmpty()) {
            return dir + QLatin1Char('/') + matches.first();
        }
    }
    return {};
}
} // namespace

int XbpsSecurityReport::criticalCount() const
{
    int count = 0;
    for (const XbpsSecurityFinding &f : findings) {
        if (f.severity == XbpsSecuritySeverity::Critical) {
            ++count;
        }
    }
    return count;
}

int XbpsSecurityReport::warningCount() const
{
    int count = 0;
    for (const XbpsSecurityFinding &f : findings) {
        if (f.severity == XbpsSecuritySeverity::Warning) {
            ++count;
        }
    }
    return count;
}

QVector<XbpsSecurityFinding> XbpsSecurityVerifier::auditScript(const QString &pkgver,
                                                               const QString &scriptPath,
                                                               const QString &scriptContent)
{
    QVector<XbpsSecurityFinding> findings;
    if (scriptContent.trimmed().isEmpty()) {
        return findings;
    }

    const QStringList rawLines = scriptContent.split(QLatin1Char('\n'));

    // Rejoin backslash-continued lines while preserving the starting 1-indexed line number.
    struct LogicalLine {
        int lineNumber = 1;
        QString text;
    };
    QVector<LogicalLine> logicalLines;
    LogicalLine current;
    bool accumulating = false;

    for (int i = 0; i < rawLines.size(); ++i) {
        QString raw = rawLines.at(i);
        if (raw.endsWith(QLatin1Char('\r'))) {
            raw.chop(1);
        }
        const QString noComment = stripShellComment(raw).trimmed();
        if (noComment.isEmpty()) {
            if (accumulating) {
                logicalLines.append(current);
                current = {};
                accumulating = false;
            }
            continue;
        }

        if (!accumulating) {
            current.lineNumber = i + 1;
            current.text = noComment;
            accumulating = true;
        } else {
            current.text += QLatin1Char(' ') + noComment;
        }

        if (current.text.endsWith(QLatin1Char('\\'))) {
            current.text.chop(1);
            current.text = current.text.trimmed();
        } else {
            logicalLines.append(current);
            current = {};
            accumulating = false;
        }
    }
    if (accumulating && !current.text.isEmpty()) {
        logicalLines.append(current);
    }

    const QVector<ScriptRule> &rules = scriptRules();
    QSet<QString> dedupKeys;

    for (const LogicalLine &line : logicalLines) {
        for (const ScriptRule &rule : rules) {
            const QRegularExpressionMatch m = rule.regex.match(line.text);
            if (!m.hasMatch()) {
                continue;
            }
            const QString key = QStringLiteral("%1:%2:%3")
                                    .arg(QLatin1String(rule.ruleId))
                                    .arg(line.lineNumber)
                                    .arg(scriptPath);
            if (dedupKeys.contains(key)) {
                continue;
            }
            dedupKeys.insert(key);

            XbpsSecurityFinding f;
            f.severity = rule.severity;
            f.pkgver = pkgver;
            f.sourceFile = scriptPath;
            f.lineNumber = line.lineNumber;
            f.ruleId = QString::fromLatin1(rule.ruleId);
            f.title = QString::fromLatin1(rule.title);
            f.detail = line.text.size() > 180 ? line.text.left(177) + QStringLiteral("…") : line.text;
            findings.append(f);
        }
    }

    return findings;
}

QVector<XbpsSecurityFinding> XbpsSecurityVerifier::auditArchiveEntry(const QString &pkgver,
                                                                     const QString &pkgName,
                                                                     const QString &entryPath,
                                                                     quint32 mode,
                                                                     char typeFlag)
{
    QVector<XbpsSecurityFinding> findings;
    if (entryPath.isEmpty()) {
        return findings;
    }

    // 1. Path traversal check (".." component or control characters)
    const QStringList segments = entryPath.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (segments.contains(QStringLiteral(".."))) {
        XbpsSecurityFinding f;
        f.severity = XbpsSecuritySeverity::Critical;
        f.pkgver = pkgver;
        f.sourceFile = QStringLiteral("archive");
        f.ruleId = QStringLiteral("archive-path-traversal");
        f.title = QStringLiteral("Archive contains path traversal ('..') entry");
        f.detail = entryPath;
        findings.append(f);
        return findings;
    }

    const QString normPath = normalizeTarPath(entryPath);
    const bool isRegularFile = (typeFlag == '0' || typeFlag == '\0');
    const bool isLink = (typeFlag == '1' || typeFlag == '2');

    // 2. Sensitive system authentication/privilege files written or linked by non-core packages
    const bool isSensitiveAuthPath =
        normPath == QLatin1String("/etc/sudoers")
        || normPath.startsWith(QStringLiteral("/etc/sudoers.d/"))
        || normPath == QLatin1String("/etc/shadow")
        || normPath == QLatin1String("/etc/passwd")
        || normPath == QLatin1String("/etc/ld.so.preload")
        || normPath == QLatin1String("/root/.ssh/authorized_keys");

    if ((isRegularFile || isLink) && isSensitiveAuthPath && !isAllowedCoreAuthPackage(pkgName)) {
        XbpsSecurityFinding f;
        f.severity = XbpsSecuritySeverity::Critical;
        f.pkgver = pkgver;
        f.sourceFile = normPath;
        f.ruleId = QStringLiteral("sensitive-auth-file-payload");
        f.title = QStringLiteral("Package ships sensitive system privilege/authentication file");
        f.detail = normPath;
        findings.append(f);
    }

    // 3. World-writable system binaries or configs (o+w)
    if (isRegularFile && (mode & 0002u) != 0) {
        const bool inSensitiveDir =
            normPath.startsWith(QStringLiteral("/usr/bin/"))
            || normPath.startsWith(QStringLiteral("/usr/sbin/"))
            || normPath.startsWith(QStringLiteral("/bin/"))
            || normPath.startsWith(QStringLiteral("/sbin/"))
            || normPath.startsWith(QStringLiteral("/usr/libexec/"))
            || normPath.startsWith(QStringLiteral("/etc/"));
        if (inSensitiveDir) {
            XbpsSecurityFinding f;
            f.severity = XbpsSecuritySeverity::Critical;
            f.pkgver = pkgver;
            f.sourceFile = normPath;
            f.ruleId = QStringLiteral("world-writable-system-file");
            f.title = QStringLiteral("Package ships world-writable system binary or config");
            f.detail = QStringLiteral("%1 (mode %2)").arg(normPath, QString::number(mode & 07777u, 8));
            findings.append(f);
        }
    }

    // 4. Unexpected SUID/SGID binary
    if (isRegularFile && (mode & 06000u) != 0 && !isKnownLegitSuidBinary(normPath)) {
        XbpsSecurityFinding f;
        f.severity = XbpsSecuritySeverity::Warning;
        f.pkgver = pkgver;
        f.sourceFile = normPath;
        f.ruleId = QStringLiteral("unexpected-suid-sgid");
        f.title = QStringLiteral("Package contains SUID/SGID binary");
        f.detail = QStringLiteral("%1 (mode %2)").arg(normPath, QString::number(mode & 07777u, 8));
        findings.append(f);
    }

    return findings;
}

XbpsSecurityReport XbpsSecurityVerifier::auditArchiveFile(const QString &archivePath,
                                                          const QString &pkgver,
                                                          const QString &repoUrl,
                                                          bool repoRsaSigned,
                                                          bool requireSig2)
{
    XbpsSecurityReport report;
    const QString pkgName = splitPkgNameFromPkgVer(pkgver);

    if (!repoUrl.isEmpty()) {
        if (!repoRsaSigned) {
            XbpsSecurityFinding f;
            f.severity = XbpsSecuritySeverity::Warning;
            f.pkgver = pkgver;
            f.sourceFile = QStringLiteral("repository");
            f.ruleId = QStringLiteral("unsigned-repository");
            f.title = QStringLiteral("Package comes from an unsigned repository");
            f.detail = repoUrl;
            report.findings.append(f);
        }
        if (repoUrl.startsWith(QStringLiteral("http://"), Qt::CaseInsensitive)) {
            XbpsSecurityFinding f;
            f.severity = XbpsSecuritySeverity::Warning;
            f.pkgver = pkgver;
            f.sourceFile = QStringLiteral("repository");
            f.ruleId = QStringLiteral("plaintext-http-repo");
            f.title = QStringLiteral("Package repository uses unencrypted HTTP");
            f.detail = repoUrl;
            report.findings.append(f);
        }
    }

    if (requireSig2 && repoRsaSigned && !QFileInfo::exists(archivePath + QStringLiteral(".sig2"))) {
        XbpsSecurityFinding f;
        f.severity = XbpsSecuritySeverity::Warning;
        f.pkgver = pkgver;
        f.sourceFile = QStringLiteral("signature");
        f.ruleId = QStringLiteral("missing-sig2-file");
        f.title = QStringLiteral("Missing .sig2 RSA signature file alongside cached archive");
        f.detail = archivePath + QStringLiteral(".sig2");
        report.findings.append(f);
    }

    QFile file(archivePath);
    if (!file.open(QIODevice::ReadOnly)) {
        report.archivesMissing = 1;
        XbpsSecurityFinding f;
        f.severity = XbpsSecuritySeverity::Critical;
        f.pkgver = pkgver;
        f.sourceFile = QStringLiteral("archive");
        f.ruleId = QStringLiteral("archive-unreadable");
        f.title = QStringLiteral("Could not open package archive for security verification");
        f.detail = archivePath;
        report.findings.append(f);
        report.passed = false;
        return report;
    }

    ZstdStreamReader reader(file);
    if (!reader.valid()) {
        XbpsSecurityFinding f;
        f.severity = XbpsSecuritySeverity::Critical;
        f.pkgver = pkgver;
        f.sourceFile = QStringLiteral("archive");
        f.ruleId = QStringLiteral("zstd-init-failed");
        f.title = QStringLiteral("Failed to initialize Zstandard decoder");
        f.detail = archivePath;
        report.findings.append(f);
        report.passed = false;
        return report;
    }

    report.packagesScanned = 1;

    char header[512];
    QString pendingPaxPath;
    QString pendingGnuLongName;
    int zeroBlocks = 0;
    int entriesSeen = 0;
    constexpr quint64 kMaxAllowedTarEntrySize = (1ull << 40); // 1 TiB sanity cap against uint64 overflow

    while (reader.readExact(header, 512)) {
        if (isAllZeroBlock(header)) {
            if (++zeroBlocks >= 2) {
                break;
            }
            continue;
        }
        zeroBlocks = 0;
        ++entriesSeen;

        const QString baseName = extractTarString(header, 100);
        const quint32 mode = static_cast<quint32>(parseTarOctal(header + 100, 8));
        const quint64 fileSize = parseTarOctal(header + 124, 12);
        const char typeFlag = header[156];
        const QString prefix = extractTarString(header + 345, 155);

        if (fileSize > kMaxAllowedTarEntrySize) {
            XbpsSecurityFinding f;
            f.severity = XbpsSecuritySeverity::Critical;
            f.pkgver = pkgver;
            f.sourceFile = QStringLiteral("archive");
            f.ruleId = QStringLiteral("archive-corrupted");
            f.title = QStringLiteral("Package archive contains invalid oversized tar entry");
            f.detail = baseName;
            report.findings.append(f);
            break;
        }

        const qint64 paddedSize = static_cast<qint64>(((fileSize + 511ull) / 512ull) * 512ull);
        const qint64 payloadSize = static_cast<qint64>(fileSize);
        const qint64 padBytes = paddedSize - payloadSize;

        // PAX extended header ('x') or GNU longname ('L')
        if (typeFlag == 'x' || typeFlag == 'L') {
            if (payloadSize > 0 && payloadSize <= 64 * 1024) {
                QByteArray meta(payloadSize, '\0');
                if (!reader.readExact(meta.data(), payloadSize)) {
                    break;
                }
                if (padBytes > 0 && !reader.skipExact(padBytes)) {
                    break;
                }
                if (typeFlag == 'x') {
                    const QString p = parsePaxPath(meta);
                    if (!p.isEmpty()) {
                        pendingPaxPath = p;
                    }
                } else {
                    while (meta.endsWith('\0')) {
                        meta.chop(1);
                    }
                    pendingGnuLongName = QString::fromUtf8(meta);
                }
            } else {
                if (!reader.skipExact(paddedSize)) {
                    break;
                }
            }
            continue;
        }

        // Global PAX header ('g'): skip safely
        if (typeFlag == 'g') {
            if (paddedSize > 0 && !reader.skipExact(paddedSize)) {
                break;
            }
            continue;
        }

        QString entryPath;
        if (!pendingPaxPath.isEmpty()) {
            entryPath = pendingPaxPath;
            pendingPaxPath.clear();
        } else if (!pendingGnuLongName.isEmpty()) {
            entryPath = pendingGnuLongName;
            pendingGnuLongName.clear();
        } else if (!prefix.isEmpty()) {
            entryPath = prefix + QLatin1Char('/') + baseName;
        } else {
            entryPath = baseName;
        }

        const QVector<XbpsSecurityFinding> entryFindings =
            auditArchiveEntry(pkgver, pkgName, entryPath, mode, typeFlag);
        report.findings.append(entryFindings);

        const bool isRegular = (typeFlag == '0' || typeFlag == '\0');
        constexpr qint64 kMaxScriptBytes = 512 * 1024;
        if (isRegular && payloadSize > 0 && payloadSize <= kMaxScriptBytes && isInterestingScriptPath(entryPath)) {
            QByteArray content(payloadSize, '\0');
            if (!reader.readExact(content.data(), payloadSize)) {
                break;
            }
            if (padBytes > 0 && !reader.skipExact(padBytes)) {
                break;
            }
            ++report.scriptsInspected;
            const QVector<XbpsSecurityFinding> scriptFindings =
                auditScript(pkgver, entryPath, QString::fromUtf8(content));
            report.findings.append(scriptFindings);
        } else if (paddedSize > 0) {
            if (!reader.skipExact(paddedSize)) {
                break;
            }
        }
    }

    if (!reader.valid() || entriesSeen == 0) {
        XbpsSecurityFinding f;
        f.severity = XbpsSecuritySeverity::Critical;
        f.pkgver = pkgver;
        f.sourceFile = QStringLiteral("archive");
        f.ruleId = QStringLiteral("archive-corrupted");
        f.title = QStringLiteral("Package archive failed decompression integrity check");
        f.detail = !reader.valid()
            ? reader.errorString()
            : QStringLiteral("Archive contained no readable tar entries.");
        report.findings.append(f);
    }

    report.passed = (report.criticalCount() == 0);
    return report;
}

XbpsSecurityReport XbpsSecurityVerifier::verifyInstallTransaction(
    const XbpsInstallPlan &plan,
    const QVector<XbpsRepoInfo> &repos,
    const QString &cacheDir,
    const std::function<void(int current, int total, const QString &pkgver)> &onProgress)
{
    XbpsSecurityReport combined;

    auto normalizeRepoUrl = [](QString u) {
        while (u.endsWith(QLatin1Char('/'))) {
            u.chop(1);
        }
        return u;
    };
    QHash<QString, bool> repoSignedByUrl;
    for (const XbpsRepoInfo &r : repos) {
        repoSignedByUrl.insert(normalizeRepoUrl(r.url), r.rsaSigned);
    }

    QVector<const XbpsInstallPreviewItem *> targets;
    targets.reserve(plan.items.size());
    for (const XbpsInstallPreviewItem &item : plan.items) {
        const QString act = item.action.toLower();
        if (act == QLatin1String("install")
            || act == QLatin1String("update")
            || act == QLatin1String("reinstall")) {
            targets.append(&item);
        }
    }

    const int totalTargets = targets.size();
    for (int idx = 0; idx < totalTargets; ++idx) {
        const XbpsInstallPreviewItem &item = *targets.at(idx);
        if (onProgress) {
            onProgress(idx + 1, totalTargets, item.pkgver);
        }

        const QString archivePath = locatePackageArchive(item, cacheDir);
        if (archivePath.isEmpty()) {
            ++combined.archivesMissing;
            XbpsSecurityFinding f;
            f.severity = XbpsSecuritySeverity::Critical;
            f.pkgver = item.pkgver;
            f.sourceFile = QStringLiteral("archive");
            f.ruleId = QStringLiteral("archive-missing-from-cache");
            f.title = QStringLiteral("Downloaded .xbps archive was not found for pre-install verification");
            f.detail = QStringLiteral("%1 (%2)").arg(item.pkgver, item.arch);
            combined.findings.append(f);
            continue;
        }

        const bool isRemote = item.repoUrl.startsWith(QStringLiteral("http://"), Qt::CaseInsensitive)
            || item.repoUrl.startsWith(QStringLiteral("https://"), Qt::CaseInsensitive);
        const bool rsaSigned = repoSignedByUrl.value(normalizeRepoUrl(item.repoUrl), true);

        const XbpsSecurityReport single = auditArchiveFile(
            archivePath, item.pkgver, item.repoUrl, rsaSigned, isRemote);

        combined.packagesScanned += single.packagesScanned;
        combined.scriptsInspected += single.scriptsInspected;
        combined.archivesMissing += single.archivesMissing;
        combined.findings.append(single.findings);
    }

    const int crit = combined.criticalCount();
    const int warn = combined.warningCount();
    combined.passed = (crit == 0);

    if (crit > 0) {
        combined.logLines.append(
            QStringLiteral("  [SECURITY BLOCKED] Audited %1 package(s) and %2 script(s): %3 critical threat(s), %4 warning(s).")
                .arg(combined.packagesScanned)
                .arg(combined.scriptsInspected)
                .arg(crit)
                .arg(warn));
    } else {
        combined.logLines.append(
            QStringLiteral("  [SECURITY OK] Audited %1 package(s) and %2 script(s): 0 critical threats, %3 warning(s).")
                .arg(combined.packagesScanned)
                .arg(combined.scriptsInspected)
                .arg(warn));
    }

    for (const XbpsSecurityFinding &f : combined.findings) {
        const QString sev = f.severity == XbpsSecuritySeverity::Critical
            ? QStringLiteral("BLOCKED")
            : QStringLiteral("WARN");
        const QString loc = f.lineNumber > 0
            ? QStringLiteral("%1:%2").arg(f.sourceFile).arg(f.lineNumber)
            : f.sourceFile;
        combined.logLines.append(
            QStringLiteral("    [%1] %2 (%3) — %4: %5")
                .arg(sev, f.pkgver, loc, f.title, f.detail));
    }

    return combined;
}
