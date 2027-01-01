#include "maintenancedb.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QUuid>

namespace
{
constexpr int kSchemaVersion = 1;
constexpr int kMaxChangeLogEntries = 250;
constexpr int kMaxRecentRuns = 50;
constexpr int kMaxExcludedItemsPerRule = 100;

void appendUniqueExcludedItems(QStringList &target, const QStringList &incoming)
{
    for (const QString &raw : incoming) {
        const QString item = MaintenanceDatabase::cleanDisplayLine(raw);
        if (item.isEmpty()) {
            continue;
        }
        if (!target.contains(item)) {
            target.append(item);
            if (target.size() >= kMaxExcludedItemsPerRule) {
                break;
            }
        }
    }
}

QString nowIso()
{
    return QDateTime::currentDateTime().toString(Qt::ISODate);
}

MaintenanceExclusion makeBuiltIn(const QString &slug,
                                 ExclusionScope scope,
                                 ExclusionMatchType matchType,
                                 const QString &pattern,
                                 const QString &labelEn,
                                 const QString &labelEs,
                                 const QString &reasonEn,
                                 const QString &reasonEs,
                                 const QString &sectionHint)
{
    MaintenanceExclusion e;
    e.id = QStringLiteral("builtin:") + slug;
    e.scope = scope;
    e.matchType = matchType;
    e.pattern = pattern;
    e.label = labelEn;
    e.labelEs = labelEs;
    e.reason = reasonEn;
    e.reasonEs = reasonEs;
    e.sectionHint = sectionHint;
    e.builtIn = true;
    e.enabled = true;
    return e;
}
} // namespace

bool MaintenanceExclusion::isPatternValid(QString *errorOut) const
{
    const QString trimmed = pattern.trimmed();
    if (trimmed.isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Pattern cannot be empty.");
        }
        return false;
    }
    if (matchType == ExclusionMatchType::Regex) {
        const QRegularExpression re(trimmed, QRegularExpression::CaseInsensitiveOption);
        if (!re.isValid()) {
            if (errorOut) {
                *errorOut = re.errorString();
            }
            return false;
        }
    }
    return true;
}

void MaintenanceExclusion::precompileRegex() const
{
    if (matchType != ExclusionMatchType::Regex) {
        return;
    }
    const QString pat = pattern.trimmed();
    if (pat.isEmpty()) {
        return;
    }
    if (m_cachedRegexPattern != pat) {
        m_cachedRegex = QRegularExpression(pat, QRegularExpression::CaseInsensitiveOption);
        if (m_cachedRegex.isValid()) {
            m_cachedRegex.optimize();
        }
        m_cachedRegexPattern = pat;
    }
}

bool MaintenanceExclusion::matches(const QString &text, ExclusionScope queryScope) const
{
    if (!enabled || (scope != ExclusionScope::Any && scope != queryScope)) {
        return false;
    }
    const QString pat = pattern.trimmed();
    if (pat.isEmpty() || text.isEmpty()) {
        return false;
    }

    switch (matchType) {
    case ExclusionMatchType::Contains:
        return text.contains(pat, Qt::CaseInsensitive);
    case ExclusionMatchType::Exact:
        return text.trimmed().compare(pat, Qt::CaseInsensitive) == 0;
    case ExclusionMatchType::Regex: {
        precompileRegex();
        return m_cachedRegex.isValid() && m_cachedRegex.match(text).hasMatch();
    }
    }
    return false;
}

QString MaintenanceExclusion::displayLabel(bool spanish) const
{
    if (spanish && !labelEs.trimmed().isEmpty()) {
        return labelEs;
    }
    return label.trimmed().isEmpty() ? pattern : label;
}

QString MaintenanceExclusion::displayReason(bool spanish) const
{
    if (spanish && !reasonEs.trimmed().isEmpty()) {
        return reasonEs;
    }
    return reason;
}

MaintenanceDatabase::MaintenanceDatabase()
    : m_exclusions(builtInDefaults())
{
}

QString MaintenanceDatabase::defaultStoragePath()
{
    const QString dataBase = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    if (dataBase.isEmpty()) {
        return {};
    }
    return dataBase + QStringLiteral("/nexoid/maintenance-db.json");
}

QString MaintenanceDatabase::currentHostName()
{
    const QString host = QHostInfo::localHostName().trimmed();
    return host.isEmpty() ? QStringLiteral("localhost") : host;
}

QString MaintenanceDatabase::scopeToKey(ExclusionScope scope)
{
    switch (scope) {
    case ExclusionScope::Log:
        return QStringLiteral("log");
    case ExclusionScope::Xbps:
        return QStringLiteral("xbps");
    case ExclusionScope::Check:
        return QStringLiteral("check");
    case ExclusionScope::Any:
        return QStringLiteral("any");
    }
    return QStringLiteral("log");
}

ExclusionScope MaintenanceDatabase::scopeFromKey(const QString &key)
{
    const QString low = key.trimmed().toLower();
    if (low == QLatin1String("xbps")) {
        return ExclusionScope::Xbps;
    }
    if (low == QLatin1String("check")) {
        return ExclusionScope::Check;
    }
    if (low == QLatin1String("any")) {
        return ExclusionScope::Any;
    }
    return ExclusionScope::Log;
}

QString MaintenanceDatabase::matchTypeToKey(ExclusionMatchType matchType)
{
    switch (matchType) {
    case ExclusionMatchType::Contains:
        return QStringLiteral("contains");
    case ExclusionMatchType::Exact:
        return QStringLiteral("exact");
    case ExclusionMatchType::Regex:
        return QStringLiteral("regex");
    }
    return QStringLiteral("contains");
}

ExclusionMatchType MaintenanceDatabase::matchTypeFromKey(const QString &key)
{
    const QString low = key.trimmed().toLower();
    if (low == QLatin1String("exact")) {
        return ExclusionMatchType::Exact;
    }
    if (low == QLatin1String("regex")) {
        return ExclusionMatchType::Regex;
    }
    return ExclusionMatchType::Contains;
}

QString MaintenanceDatabase::cleanDisplayLine(const QString &line)
{
    QString s = line.simplified();
    if (s.isEmpty()) {
        return {};
    }
    static const QRegularExpression spaceBeforeParenRe(QStringLiteral("\\s+\\)"));
    static const QRegularExpression spaceAfterOpenParenRe(QStringLiteral("\\(\\s+"));
    static const QRegularExpression spaceAfterOpenBracketRe(QStringLiteral("\\[\\s+"));
    static const QRegularExpression spaceBeforeCloseBracketRe(QStringLiteral("\\s+\\]"));
    if (s.contains(QLatin1String(" )"))) {
        s.replace(spaceBeforeParenRe, QStringLiteral(")"));
    }
    if (s.contains(QLatin1String("( "))) {
        s.replace(spaceAfterOpenParenRe, QStringLiteral("("));
    }
    if (s.contains(QLatin1String("[ "))) {
        s.replace(spaceAfterOpenBracketRe, QStringLiteral("["));
    }
    if (s.contains(QLatin1String(" ]"))) {
        s.replace(spaceBeforeCloseBracketRe, QStringLiteral("]"));
    }
    return s;
}

QString MaintenanceDatabase::normalizeLogLine(const QString &line)
{
    QString norm = line.trimmed();
    if (norm.isEmpty()) {
        return {};
    }
    static const QRegularExpression isoTsRe(
        QStringLiteral("^\\d{4}-\\d{2}-\\d{2}[T_ ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?Z?\\s*"));
    static const QRegularExpression facRe(
        QStringLiteral("^[a-z0-9_-]+\\.(?:emerg|alert|crit|err|warn|notice|info|debug):\\s*"));
    static const QRegularExpression syslogTsRe(
        QStringLiteral("^[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}\\s+"));
    static const QRegularExpression dmesgTsRe(QStringLiteral("^\\[\\s*[\\d.]+\\]\\s*"));
    static const QRegularExpression pidRe(QStringLiteral("\\b([a-zA-Z0-9_.-]+)\\[\\d+\\]:"));
    static const QRegularExpression floatTsRe(QStringLiteral("\\[\\d+\\.\\d+\\]"));
    static const QRegularExpression pairTsRe(QStringLiteral("\\[\\s*\\d+\\]\\[\\s*[\\d.]+\\]"));
    static const QRegularExpression idRe(QStringLiteral("\\bID=\\d+\\b"));

    if (norm.size() >= 19 && norm.at(0).isDigit() && norm.at(4) == QLatin1Char('-')) {
        norm.remove(isoTsRe);
    }
    if (!norm.isEmpty() && norm.contains(QLatin1Char(':')) && norm.contains(QLatin1Char('.'))) {
        norm.remove(facRe);
    }
    if (norm.size() >= 15 && norm.at(0).isUpper() && norm.at(1).isLower()) {
        norm.remove(syslogTsRe);
    }
    if (norm.startsWith(QLatin1Char('['))) {
        norm.remove(dmesgTsRe);
    }
    if (norm.contains(QLatin1Char('['))) {
        if (norm.contains(QLatin1String("]:"))) {
            norm.replace(pidRe, QStringLiteral("\\1[<pid>]:"));
        }
        if (norm.contains(QLatin1Char('.'))) {
            norm.replace(floatTsRe, QStringLiteral("[<ts>]"));
        }
        if (norm.contains(QLatin1String("]["))) {
            norm.replace(pairTsRe, QStringLiteral("[<pid>][<ts>]"));
        }
    }
    if (norm.contains(QLatin1String("ID="))) {
        norm.replace(idRe, QStringLiteral("ID=<id>"));
    }
    norm = cleanDisplayLine(norm);
    if (norm.size() > 180) {
        norm.truncate(180);
    }
    return norm.trimmed();
}

QString MaintenanceDatabase::suggestPatternFromResult(ExclusionScope scope, const QString &rawText)
{
    QString text = rawText.trimmed();
    // Strip leading detail bullet markers
    if (text.startsWith(QStringLiteral("• "))) {
        text = text.mid(2).trimmed();
    } else if (text.startsWith(QStringLiteral("· "))) {
        text = text.mid(2).trimmed();
    }

    if (scope == ExclusionScope::Log || scope == ExclusionScope::Any) {
        // Strip "[source] (xN) " prefixes from formatted log detail lines
        static const QRegularExpression srcPrefixRe(
            QStringLiteral("^\\[[^\\]]+\\](?:\\s*\\(x\\d+\\))?\\s*"));
        const bool hadLogSourcePrefix = srcPrefixRe.match(text).hasMatch();
        text.remove(srcPrefixRe);
        if (scope == ExclusionScope::Any) {
            static const QRegularExpression errPrefixRe(QStringLiteral("^ERROR:\\s*"));
            text.remove(errPrefixRe);
        }
        if (scope == ExclusionScope::Log || hadLogSourcePrefix) {
            text = normalizeLogLine(text);
            // Trim past the last [<pid>] / [<ts>] placeholder so the pattern matches
            // both raw and normalized lines across reboots, PIDs, and timestamps.
            static const QRegularExpression placeholderTokenRe(QStringLiteral("\\[<(?:pid|ts)>\\]"));
            QRegularExpressionMatchIterator it = placeholderTokenRe.globalMatch(text);
            int lastEnd = -1;
            while (it.hasNext()) {
                lastEnd = it.next().capturedEnd();
            }
            if (lastEnd > 0 && lastEnd < text.size()) {
                QString tail = text.mid(lastEnd);
                while (tail.startsWith(QLatin1Char(':')) || tail.startsWith(QLatin1Char(' '))) {
                    tail.remove(0, 1);
                }
                if (tail.size() >= 16) {
                    text = tail.trimmed();
                }
            }
        }
    } else if (scope == ExclusionScope::Xbps) {
        // Keep the package + path fragment cleanly (e.g. "rtkit: ... /etc/sv/rtkit/run")
        static const QRegularExpression errPrefixRe(QStringLiteral("^ERROR:\\s*"));
        text.remove(errPrefixRe);
    }

    return text.trimmed();
}

QString MaintenanceDatabase::buildMergedRegexPattern(ExclusionScope scope, const QStringList &rawItems)
{
    QStringList uniquePatterns;
    QSet<QString> seenLower;
    for (const QString &raw : rawItems) {
        const QString pat = suggestPatternFromResult(scope, raw);
        if (pat.isEmpty()) {
            continue;
        }
        const QString key = pat.toLower();
        if (!seenLower.contains(key)) {
            seenLower.insert(key);
            uniquePatterns.append(pat);
        }
    }
    if (uniquePatterns.isEmpty()) {
        return {};
    }
    if (uniquePatterns.size() == 1) {
        return uniquePatterns.first();
    }
    QStringList escaped;
    escaped.reserve(uniquePatterns.size());
    for (const QString &pat : uniquePatterns) {
        escaped.append(QRegularExpression::escape(pat));
    }
    return QStringLiteral("(?:") + escaped.join(QLatin1Char('|')) + QLatin1Char(')');
}

QStringList MaintenanceDatabase::splitRegexBranches(const QString &pattern)
{
    QString s = pattern.trimmed();
    if (s.isEmpty()) {
        return {};
    }
    // Unwrap a single outer non-capturing or capturing group: (?:a|b|c) or (a|b|c)
    while (s.size() >= 3 && s.startsWith(QLatin1Char('(')) && s.endsWith(QLatin1Char(')'))) {
        int depth = 0;
        bool escaped = false;
        bool inClass = false;
        bool closesAtEnd = true;
        for (int i = 0; i < s.size(); ++i) {
            const QChar c = s.at(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == QLatin1Char('\\')) {
                escaped = true;
                continue;
            }
            if (c == QLatin1Char('[') && !inClass) {
                inClass = true;
            } else if (c == QLatin1Char(']') && inClass) {
                inClass = false;
            } else if (!inClass) {
                if (c == QLatin1Char('(')) {
                    ++depth;
                } else if (c == QLatin1Char(')')) {
                    --depth;
                    if (depth == 0 && i < s.size() - 1) {
                        closesAtEnd = false;
                        break;
                    }
                }
            }
        }
        if (!closesAtEnd || depth != 0) {
            break;
        }
        if (s.startsWith(QStringLiteral("(?:"))) {
            s = s.mid(3, s.size() - 4);
        } else {
            s = s.mid(1, s.size() - 2);
        }
    }

    QStringList branches;
    QString cur;
    int depth = 0;
    bool escaped = false;
    bool inClass = false;
    for (int i = 0; i < s.size(); ++i) {
        const QChar c = s.at(i);
        if (escaped) {
            cur.append(c);
            escaped = false;
            continue;
        }
        if (c == QLatin1Char('\\')) {
            cur.append(c);
            escaped = true;
            continue;
        }
        if (c == QLatin1Char('[') && !inClass) {
            inClass = true;
            cur.append(c);
        } else if (c == QLatin1Char(']') && inClass) {
            inClass = false;
            cur.append(c);
        } else if (!inClass && c == QLatin1Char('(')) {
            ++depth;
            cur.append(c);
        } else if (!inClass && c == QLatin1Char(')')) {
            if (depth > 0) --depth;
            cur.append(c);
        } else if (!inClass && depth == 0 && c == QLatin1Char('|')) {
            const QString trimmed = cur.trimmed();
            if (!trimmed.isEmpty()) {
                branches.append(trimmed);
            }
            cur.clear();
        } else {
            cur.append(c);
        }
    }
    const QString tail = cur.trimmed();
    if (!tail.isEmpty()) {
        branches.append(tail);
    }
    return branches;
}

QVector<MaintenanceExclusion> MaintenanceDatabase::builtInDefaults()
{
    // Minimal, community-verified universal Void Linux + KDE Plasma 6 benign notices.
    // Hardware- or host-specific quirks (Wi-Fi, BIOS ACPI/WMI, NIC ASPM, custom /etc/sv files, etc.)
    // are intentionally left out so each user adds only what belongs to their own PC via Results -> Exclude.
    QVector<MaintenanceExclusion> list;
    list.reserve(9);

    const QString logSec = QStringLiteral("Smart Log Analysis");
    const QString gpuSec = QStringLiteral("DKMS, GPU & Session");

    list.append(makeBuiltIn(
        QStringLiteral("kde-dbus-locale-c"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("(?:org\\.kde\\.\\S+.*Detected locale \"C\"|Detected locale \"C\" with character encoding \"ANSI_X3\\.4-1968\")"),
        QStringLiteral("KDE / Qt6 D-Bus helper locale 'C' fallback"),
        QStringLiteral("Fallback de idioma 'C' en auxiliares D-Bus de KDE / Qt6"),
        QStringLiteral("Harmless Qt6 fallback emitted when system D-Bus helpers run under Void's default C locale."),
        QStringLiteral("Aviso inofensivo de Qt6 cuando los auxiliares D-Bus del sistema se ejecutan con la configuración regional C de Void."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("ufw-block"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("\\[UFW BLOCK\\]"),
        QStringLiteral("UFW firewall normal block log ([UFW BLOCK])"),
        QStringLiteral("Registro normal de bloqueo del cortafuegos UFW ([UFW BLOCK])"),
        QStringLiteral("Standard packet-drop log produced by UFW when blocking unsolicited traffic."),
        QStringLiteral("Registro estándar generado por UFW al bloquear tráfico no solicitado."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("nm-modemmanager-absent"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("modem-manager: error poking ModemManager:.*ServiceUnknown"),
        QStringLiteral("NetworkManager ModemManager unavailable (no cellular modem)"),
        QStringLiteral("ModemManager no disponible en NetworkManager (sin módem celular)"),
        QStringLiteral("Expected on Void Linux desktops/laptops using NetworkManager without a cellular WWAN modem."),
        QStringLiteral("Esperado en equipos Void Linux con NetworkManager sin módem celular WWAN."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("nm-shutdown-dispatcher"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("NetworkManager\\[(?:\\d+|<pid>)\\]:\\s+<warn>\\s+\\[(?:[\\d.]+|<ts>)\\]\\s+dispatcher:\\s+\\(\\d+\\)\\s+failed\\s+\\(after\\s+[\\d.]+\\s+sec\\):\\s+The connection is closed"),
        QStringLiteral("NetworkManager shutdown dispatcher D-Bus closed race (runit teardown)"),
        QStringLiteral("Cierre D-Bus del dispatcher de NetworkManager al apagar (runit)"),
        QStringLiteral("Harmless race condition during runit shutdown when D-Bus stops before NetworkManager dispatcher."),
        QStringLiteral("Condición de carrera inofensiva durante el apagado de runit cuando D-Bus se detiene antes que el dispatcher."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("nvidia-out-of-tree-taint"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("(?:loading out-of-tree module taints kernel\\.|module license 'NVIDIA' taints kernel\\.|module verification failed: signature and/or required key missing - tainting kernel|NVRM:\\s+loading NVIDIA UNIX (?:Open )?Kernel Module)"),
        QStringLiteral("Out-of-tree / DKMS kernel module load & taint notice"),
        QStringLiteral("Aviso de carga / taint de módulo del kernel externo o DKMS"),
        QStringLiteral("Standard Linux kernel notice and NVIDIA driver startup banner when loading proprietary or DKMS modules on Void Linux."),
        QStringLiteral("Aviso estándar del kernel Linux y banner de inicio del controlador NVIDIA al cargar módulos propietarios o DKMS en Void Linux."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("sudo-noninteractive-probe"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("sudo:\\s*(pam_unix\\(sudo:auth\\): (conversation failed|auth could not identify password)|.*a password is required\\s*;.*COMMAND=(/usr/)?s?bin/true)"),
        QStringLiteral("Non-interactive sudo probe (sudo -n true)"),
        QStringLiteral("Sondeo no interactivo de sudo (sudo -n true)"),
        QStringLiteral("Normal PAM log when tools check whether sudo credentials are already cached."),
        QStringLiteral("Registro PAM normal cuando una herramienta comprueba si las credenciales de sudo siguen en caché."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("elogind-inhibit-inprogress"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("org\\.freedesktop\\.login1\\.OperationInProgress"),
        QStringLiteral("elogind suspend/shutdown inhibitor lock transition (OperationInProgress)"),
        QStringLiteral("Transición de bloqueo inhibidor de elogind al suspender/apagar (OperationInProgress)"),
        QStringLiteral("Benign UPower / NetworkManager race on Void Linux when a sleep or shutdown transition is already in progress."),
        QStringLiteral("Condición de carrera inofensiva de UPower / NetworkManager en Void Linux cuando ya hay una suspensión o apagado en curso."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("chronyd-offline-jump"),
        ExclusionScope::Log,
        ExclusionMatchType::Regex,
        QStringLiteral("chronyd\\[(?:\\d+|<pid>)\\]:\\s+(?:Forward time jump detected!|Can't synchronise: no selectable sources)"),
        QStringLiteral("chronyd offline / wake-from-sleep clock sync notice"),
        QStringLiteral("Aviso de sincronización de chronyd sin red o tras despertar"),
        QStringLiteral("Normal chrony notice on Void Linux right after boot or waking from suspend before network connectivity returns."),
        QStringLiteral("Aviso normal de chrony en Void Linux justo tras arrancar o despertar de suspensión antes de recuperar la red."),
        logSec));

    list.append(makeBuiltIn(
        QStringLiteral("check-portal-idle"),
        ExclusionScope::Check,
        ExclusionMatchType::Contains,
        QStringLiteral("xdg-desktop-portal-kde"),
        QStringLiteral("xdg-desktop-portal-kde idle (D-Bus on-demand activation intact)"),
        QStringLiteral("xdg-desktop-portal-kde inactivo (activación D-Bus bajo demanda intacta)"),
        QStringLiteral("KDE Plasma activates xdg-desktop-portal-kde automatically via D-Bus on first portal request."),
        QStringLiteral("KDE Plasma activa xdg-desktop-portal-kde automáticamente mediante D-Bus ante la primera solicitud."),
        gpuSec));

    return list;
}

bool MaintenanceDatabase::load(const QString &filePath)
{
    m_exclusions = builtInDefaults();
    m_changeLog.clear();
    m_recentRuns.clear();
    m_hostProfile = MaintenanceHostProfile();

    if (filePath.isEmpty()) {
        return false;
    }

    QFile file(filePath);
    if (!file.exists()) {
        return true;
    }
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return false;
    }

    const QJsonObject root = doc.object();

    // Host profile
    if (root.value(QStringLiteral("hostProfile")).isObject()) {
        const QJsonObject hp = root.value(QStringLiteral("hostProfile")).toObject();
        m_hostProfile.hostname = hp.value(QStringLiteral("hostname")).toString();
        m_hostProfile.kernel = hp.value(QStringLiteral("kernel")).toString();
        m_hostProfile.rootFs = hp.value(QStringLiteral("rootFs")).toString();
        m_hostProfile.hasBattery = hp.value(QStringLiteral("hasBattery")).toBool(false);
        m_hostProfile.hasFlatpak = hp.value(QStringLiteral("hasFlatpak")).toBool(false);
        m_hostProfile.updatedAtIso = hp.value(QStringLiteral("updatedAt")).toString();
        const QJsonArray gpuArr = hp.value(QStringLiteral("gpus")).toArray();
        for (const QJsonValue &v : gpuArr) {
            const QString g = v.toString().trimmed();
            if (!g.isEmpty()) {
                m_hostProfile.gpus.append(g);
            }
        }
    }

    // Index built-ins so saved user overrides (enabled state, stats, samples) merge cleanly.
    QHash<QString, int> builtInIndex;
    for (int i = 0; i < m_exclusions.size(); ++i) {
        builtInIndex.insert(m_exclusions[i].id, i);
    }

    const QJsonArray exclArr = root.value(QStringLiteral("exclusions")).toArray();
    for (const QJsonValue &val : exclArr) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject obj = val.toObject();
        const QString id = obj.value(QStringLiteral("id")).toString().trimmed();
        if (id.isEmpty()) {
            continue;
        }

        if (builtInIndex.contains(id)) {
            MaintenanceExclusion &target = m_exclusions[builtInIndex.value(id)];
            target.enabled = obj.value(QStringLiteral("enabled")).toBool(true);
            target.matchCount = qMax(0, obj.value(QStringLiteral("matchCount")).toInt(0));
            target.lastMatchedAtIso = obj.value(QStringLiteral("lastMatchedAt")).toString();
            const QString savedSample = obj.value(QStringLiteral("sampleLine")).toString();
            if (!savedSample.isEmpty()) {
                target.sampleLine = savedSample;
            }
            QStringList loadedItems;
            const QJsonArray itemsArr = obj.value(QStringLiteral("excludedItems")).toArray();
            for (const QJsonValue &iv : itemsArr) {
                const QString s = iv.toString().trimmed();
                if (!s.isEmpty()) {
                    loadedItems.append(s);
                }
            }
            if (!loadedItems.isEmpty()) {
                appendUniqueExcludedItems(target.excludedItems, loadedItems);
            } else if (!target.sampleLine.isEmpty()) {
                appendUniqueExcludedItems(target.excludedItems, {target.sampleLine});
            }
            continue;
        }

        if (obj.value(QStringLiteral("builtIn")).toBool(false)) {
            // Retired built-in from an older version — skip cleanly.
            continue;
        }

        MaintenanceExclusion manual;
        manual.id = id;
        manual.scope = scopeFromKey(obj.value(QStringLiteral("scope")).toString());
        manual.matchType = matchTypeFromKey(obj.value(QStringLiteral("matchType")).toString());
        manual.pattern = obj.value(QStringLiteral("pattern")).toString();
        manual.label = obj.value(QStringLiteral("label")).toString();
        manual.labelEs = obj.value(QStringLiteral("labelEs")).toString();
        manual.reason = obj.value(QStringLiteral("reason")).toString();
        manual.reasonEs = obj.value(QStringLiteral("reasonEs")).toString();
        manual.sectionHint = obj.value(QStringLiteral("sectionHint")).toString();
        manual.sampleLine = obj.value(QStringLiteral("sampleLine")).toString();
        const QJsonArray itemsArr = obj.value(QStringLiteral("excludedItems")).toArray();
        QStringList loadedItems;
        for (const QJsonValue &iv : itemsArr) {
            const QString s = iv.toString().trimmed();
            if (!s.isEmpty()) {
                loadedItems.append(s);
            }
        }
        if (!loadedItems.isEmpty()) {
            appendUniqueExcludedItems(manual.excludedItems, loadedItems);
        } else if (!manual.sampleLine.trimmed().isEmpty()) {
            appendUniqueExcludedItems(manual.excludedItems, {manual.sampleLine});
        }
        manual.builtIn = false;
        manual.enabled = obj.value(QStringLiteral("enabled")).toBool(true);
        manual.createdAtIso = obj.value(QStringLiteral("createdAt")).toString();
        manual.lastMatchedAtIso = obj.value(QStringLiteral("lastMatchedAt")).toString();
        manual.matchCount = qMax(0, obj.value(QStringLiteral("matchCount")).toInt(0));
        manual.hostOrigin = obj.value(QStringLiteral("hostOrigin")).toString();
        if (!manual.pattern.trimmed().isEmpty()) {
            m_exclusions.append(manual);
        }
    }

    const QJsonArray changeArr = root.value(QStringLiteral("changeLog")).toArray();
    for (const QJsonValue &val : changeArr) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject obj = val.toObject();
        MaintenanceChangeRecord rec;
        rec.timestampIso = obj.value(QStringLiteral("timestamp")).toString();
        rec.action = obj.value(QStringLiteral("action")).toString();
        rec.exclusionId = obj.value(QStringLiteral("exclusionId")).toString();
        rec.summary = obj.value(QStringLiteral("summary")).toString();
        rec.host = obj.value(QStringLiteral("host")).toString();
        if (!rec.action.isEmpty()) {
            m_changeLog.append(rec);
        }
    }

    const QJsonArray runsArr = root.value(QStringLiteral("recentRuns")).toArray();
    for (const QJsonValue &val : runsArr) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject obj = val.toObject();
        MaintenanceRunRecord rec;
        rec.timestampIso = obj.value(QStringLiteral("timestamp")).toString();
        rec.mode = obj.value(QStringLiteral("mode")).toString();
        rec.status = obj.value(QStringLiteral("status")).toString();
        rec.okCount = obj.value(QStringLiteral("okCount")).toInt(0);
        rec.warnCount = obj.value(QStringLiteral("warnCount")).toInt(0);
        rec.critCount = obj.value(QStringLiteral("critCount")).toInt(0);
        rec.excludedCount = obj.value(QStringLiteral("excludedCount")).toInt(0);
        rec.freedBytes = static_cast<qint64>(obj.value(QStringLiteral("freedBytes")).toDouble(0.0));
        if (!rec.mode.isEmpty()) {
            m_recentRuns.append(rec);
        }
    }

    return true;
}

bool MaintenanceDatabase::save(const QString &filePath) const
{
    if (filePath.isEmpty()) {
        return false;
    }

    const QFileInfo fi(filePath);
    if (!QDir().mkpath(fi.absolutePath())) {
        return false;
    }

    QJsonObject hp;
    hp.insert(QStringLiteral("hostname"), m_hostProfile.hostname);
    hp.insert(QStringLiteral("kernel"), m_hostProfile.kernel);
    hp.insert(QStringLiteral("rootFs"), m_hostProfile.rootFs);
    hp.insert(QStringLiteral("hasBattery"), m_hostProfile.hasBattery);
    hp.insert(QStringLiteral("hasFlatpak"), m_hostProfile.hasFlatpak);
    hp.insert(QStringLiteral("updatedAt"), m_hostProfile.updatedAtIso);
    QJsonArray gpus;
    for (const QString &g : m_hostProfile.gpus) {
        gpus.append(g);
    }
    hp.insert(QStringLiteral("gpus"), gpus);

    QJsonArray exclArr;
    for (const MaintenanceExclusion &e : m_exclusions) {
        QJsonObject obj;
        obj.insert(QStringLiteral("id"), e.id);
        obj.insert(QStringLiteral("scope"), scopeToKey(e.scope));
        obj.insert(QStringLiteral("matchType"), matchTypeToKey(e.matchType));
        obj.insert(QStringLiteral("pattern"), e.pattern);
        obj.insert(QStringLiteral("label"), e.label);
        if (!e.labelEs.isEmpty()) {
            obj.insert(QStringLiteral("labelEs"), e.labelEs);
        }
        obj.insert(QStringLiteral("reason"), e.reason);
        if (!e.reasonEs.isEmpty()) {
            obj.insert(QStringLiteral("reasonEs"), e.reasonEs);
        }
        obj.insert(QStringLiteral("sectionHint"), e.sectionHint);
        obj.insert(QStringLiteral("sampleLine"), e.sampleLine);
        if (!e.excludedItems.isEmpty()) {
            QJsonArray itemsArr;
            for (const QString &it : e.excludedItems) {
                itemsArr.append(it);
            }
            obj.insert(QStringLiteral("excludedItems"), itemsArr);
        }
        obj.insert(QStringLiteral("builtIn"), e.builtIn);
        obj.insert(QStringLiteral("enabled"), e.enabled);
        obj.insert(QStringLiteral("createdAt"), e.createdAtIso);
        obj.insert(QStringLiteral("lastMatchedAt"), e.lastMatchedAtIso);
        obj.insert(QStringLiteral("matchCount"), e.matchCount);
        obj.insert(QStringLiteral("hostOrigin"), e.hostOrigin);
        exclArr.append(obj);
    }

    QJsonArray changeArr;
    for (const MaintenanceChangeRecord &c : m_changeLog) {
        QJsonObject obj;
        obj.insert(QStringLiteral("timestamp"), c.timestampIso);
        obj.insert(QStringLiteral("action"), c.action);
        obj.insert(QStringLiteral("exclusionId"), c.exclusionId);
        obj.insert(QStringLiteral("summary"), c.summary);
        obj.insert(QStringLiteral("host"), c.host);
        changeArr.append(obj);
    }

    QJsonArray runsArr;
    for (const MaintenanceRunRecord &r : m_recentRuns) {
        QJsonObject obj;
        obj.insert(QStringLiteral("timestamp"), r.timestampIso);
        obj.insert(QStringLiteral("mode"), r.mode);
        obj.insert(QStringLiteral("status"), r.status);
        obj.insert(QStringLiteral("okCount"), r.okCount);
        obj.insert(QStringLiteral("warnCount"), r.warnCount);
        obj.insert(QStringLiteral("critCount"), r.critCount);
        obj.insert(QStringLiteral("excludedCount"), r.excludedCount);
        obj.insert(QStringLiteral("freedBytes"), static_cast<double>(r.freedBytes));
        runsArr.append(obj);
    }

    QJsonObject root;
    root.insert(QStringLiteral("schemaVersion"), kSchemaVersion);
    root.insert(QStringLiteral("hostProfile"), hp);
    root.insert(QStringLiteral("exclusions"), exclArr);
    root.insert(QStringLiteral("changeLog"), changeArr);
    root.insert(QStringLiteral("recentRuns"), runsArr);

    QSaveFile out(filePath);
    if (!out.open(QIODevice::WriteOnly)) {
        return false;
    }
    const QByteArray payload = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (out.write(payload) != payload.size()) {
        out.cancelWriting();
        return false;
    }
    return out.commit();
}

MaintenanceBackupInfo MaintenanceDatabase::inspectBackup(const QString &backupPath)
{
    MaintenanceBackupInfo info;
    if (backupPath.trimmed().isEmpty()) {
        info.error = QStringLiteral("Backup file path is empty.");
        return info;
    }

    QFile f(backupPath);
    if (!f.exists()) {
        info.error = QStringLiteral("Backup file does not exist.");
        return info;
    }
    if (!f.open(QIODevice::ReadOnly)) {
        info.error = QStringLiteral("Could not open backup file: %1").arg(f.errorString());
        return info;
    }

    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        info.error = QStringLiteral("Invalid JSON file: %1").arg(parseErr.errorString());
        return info;
    }

    const QJsonObject root = doc.object();
    if (!root.contains(QStringLiteral("exclusions")) || !root.value(QStringLiteral("exclusions")).isArray()) {
        info.error = QStringLiteral("File is not a Nexoid Maintenance exclusions backup (missing 'exclusions' array).");
        return info;
    }

    info.schemaVersion = root.value(QStringLiteral("schemaVersion")).toInt(1);
    if (root.value(QStringLiteral("hostProfile")).isObject()) {
        info.hostOrigin = root.value(QStringLiteral("hostProfile")).toObject().value(QStringLiteral("hostname")).toString().trimmed();
    }

    QSet<QString> knownBuiltIns;
    for (const MaintenanceExclusion &b : builtInDefaults()) {
        knownBuiltIns.insert(b.id);
    }

    const QJsonArray arr = root.value(QStringLiteral("exclusions")).toArray();
    for (const QJsonValue &val : arr) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject obj = val.toObject();
        const QString id = obj.value(QStringLiteral("id")).toString().trimmed();
        if (id.isEmpty()) {
            continue;
        }
        if (knownBuiltIns.contains(id)) {
            info.builtInCount++;
            if (!obj.value(QStringLiteral("enabled")).toBool(true)) {
                info.disabledBuiltInCount++;
            }
            continue;
        }
        if (obj.value(QStringLiteral("builtIn")).toBool(false)) {
            continue;
        }

        MaintenanceExclusion candidate;
        candidate.scope = scopeFromKey(obj.value(QStringLiteral("scope")).toString());
        candidate.matchType = matchTypeFromKey(obj.value(QStringLiteral("matchType")).toString());
        candidate.pattern = obj.value(QStringLiteral("pattern")).toString().trimmed();
        if (!candidate.isPatternValid()) {
            info.invalidPatternCount++;
            continue;
        }
        info.manualCount++;
        if (info.hostOrigin.isEmpty()) {
            info.hostOrigin = obj.value(QStringLiteral("hostOrigin")).toString().trimmed();
        }
    }

    info.valid = true;
    return info;
}

bool MaintenanceDatabase::exportBackup(const QString &backupPath, QString *errorOut) const
{
    if (backupPath.trimmed().isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Backup file path is empty.");
        }
        return false;
    }
    if (!save(backupPath)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not write backup file to %1.").arg(backupPath);
        }
        return false;
    }
    return true;
}

bool MaintenanceDatabase::importBackup(const QString &backupPath,
                                       bool replaceExisting,
                                       const QString &filePath,
                                       int *importedManualOut,
                                       int *skippedDuplicatesOut,
                                       QString *errorOut)
{
    if (importedManualOut) *importedManualOut = 0;
    if (skippedDuplicatesOut) *skippedDuplicatesOut = 0;

    const MaintenanceBackupInfo check = inspectBackup(backupPath);
    if (!check.valid) {
        if (errorOut) {
            *errorOut = check.error;
        }
        return false;
    }

    MaintenanceDatabase parsed;
    if (!parsed.load(backupPath)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not read backup file.");
        }
        return false;
    }

    int importedManual = 0;
    int skippedDup = 0;

    if (replaceExisting) {
        QVector<MaintenanceExclusion> next = builtInDefaults();
        QHash<QString, int> builtInIdx;
        for (int i = 0; i < next.size(); ++i) {
            builtInIdx.insert(next[i].id, i);
        }

        QVector<MaintenanceExclusion> validManuals;
        for (const MaintenanceExclusion &e : parsed.m_exclusions) {
            if (e.builtIn) {
                if (builtInIdx.contains(e.id)) {
                    MaintenanceExclusion &dst = next[builtInIdx.value(e.id)];
                    dst.enabled = e.enabled;
                    dst.matchCount = e.matchCount;
                    dst.lastMatchedAtIso = e.lastMatchedAtIso;
                    dst.sampleLine = e.sampleLine;
                    dst.excludedItems = e.excludedItems;
                }
                continue;
            }
            if (!e.isPatternValid()) {
                continue;
            }
            validManuals.append(e);
            ++importedManual;
        }

        m_exclusions = next;
        m_exclusions.append(validManuals);
    } else {
        for (const MaintenanceExclusion &e : parsed.m_exclusions) {
            if (e.builtIn || !e.isPatternValid()) {
                continue;
            }
            if (findDuplicate(e.scope, e.matchType, e.pattern) != nullptr) {
                ++skippedDup;
                continue;
            }
            MaintenanceExclusion copy = e;
            if (copy.id.trimmed().isEmpty() || findById(copy.id) != nullptr) {
                copy.id = QStringLiteral("user:") + QUuid::createUuid().toString(QUuid::WithoutBraces);
            }
            if (copy.createdAtIso.isEmpty()) {
                copy.createdAtIso = nowIso();
            }
            m_exclusions.append(copy);
            ++importedManual;
        }
    }

    const QString fileName = QFileInfo(backupPath).fileName();
    appendChange(QStringLiteral("restored_backup"),
                 QString(),
                 replaceExisting
                     ? QStringLiteral("Restored exclusions backup '%1' (%2 manual rule(s))")
                           .arg(fileName)
                           .arg(importedManual)
                     : QStringLiteral("Merged exclusions backup '%1' (+%2 manual rule(s), %3 duplicate(s) skipped)")
                           .arg(fileName)
                           .arg(importedManual)
                           .arg(skippedDup));

    if (!filePath.isEmpty() && !save(filePath)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Backup was parsed, but saving to %1 failed.").arg(filePath);
        }
        return false;
    }

    if (importedManualOut) *importedManualOut = importedManual;
    if (skippedDuplicatesOut) *skippedDuplicatesOut = skippedDup;
    return true;
}

const MaintenanceExclusion *MaintenanceDatabase::findById(const QString &id) const
{
    for (const MaintenanceExclusion &e : m_exclusions) {
        if (e.id == id) {
            return &e;
        }
    }
    return nullptr;
}

const MaintenanceExclusion *MaintenanceDatabase::findDuplicate(ExclusionScope scope,
                                                               ExclusionMatchType matchType,
                                                               const QString &pattern,
                                                               const QString &ignoreId) const
{
    const QString clean = pattern.trimmed();
    for (const MaintenanceExclusion &e : m_exclusions) {
        if (!ignoreId.isEmpty() && e.id == ignoreId) {
            continue;
        }
        if (e.scope == scope
            && e.matchType == matchType
            && e.pattern.trimmed().compare(clean, Qt::CaseInsensitive) == 0) {
            return &e;
        }
    }
    return nullptr;
}

const MaintenanceExclusion *MaintenanceDatabase::findMatchingExclusion(ExclusionScope scope,
                                                                       const QString &text) const
{
    // Prefer user-defined manual exclusions first, then built-ins.
    for (int pass = 0; pass < 2; ++pass) {
        const bool wantBuiltIn = (pass == 1);
        for (const MaintenanceExclusion &e : m_exclusions) {
            if (e.builtIn != wantBuiltIn || !e.enabled) {
                continue;
            }
            if (e.matches(text, scope)) {
                return &e;
            }
        }
    }
    return nullptr;
}

int MaintenanceDatabase::enabledCount() const
{
    int n = 0;
    for (const MaintenanceExclusion &e : m_exclusions) {
        if (e.enabled) {
            ++n;
        }
    }
    return n;
}

int MaintenanceDatabase::manualCount() const
{
    int n = 0;
    for (const MaintenanceExclusion &e : m_exclusions) {
        if (!e.builtIn) {
            ++n;
        }
    }
    return n;
}

int MaintenanceDatabase::builtInCount() const
{
    int n = 0;
    for (const MaintenanceExclusion &e : m_exclusions) {
        if (e.builtIn) {
            ++n;
        }
    }
    return n;
}

void MaintenanceDatabase::appendChange(const QString &action,
                                       const QString &exclusionId,
                                       const QString &summary)
{
    MaintenanceChangeRecord rec;
    rec.timestampIso = nowIso();
    rec.action = action;
    rec.exclusionId = exclusionId;
    rec.summary = summary;
    rec.host = currentHostName();
    m_changeLog.prepend(rec);
    while (m_changeLog.size() > kMaxChangeLogEntries) {
        m_changeLog.removeLast();
    }
}

QString MaintenanceDatabase::addManualExclusion(const MaintenanceExclusion &item,
                                                const QString &filePath,
                                                QString *errorOut)
{
    MaintenanceExclusion entry = item;
    entry.pattern = entry.pattern.trimmed();
    entry.label = entry.label.trimmed();
    entry.reason = entry.reason.trimmed();
    entry.sectionHint = entry.sectionHint.trimmed();
    entry.sampleLine = cleanDisplayLine(entry.sampleLine);
    QStringList cleanItems;
    appendUniqueExcludedItems(cleanItems, entry.excludedItems);
    if (cleanItems.isEmpty() && !entry.sampleLine.isEmpty()) {
        cleanItems.append(entry.sampleLine);
    }
    entry.excludedItems = cleanItems;
    if (entry.sampleLine.isEmpty() && !entry.excludedItems.isEmpty()) {
        entry.sampleLine = entry.excludedItems.first();
    }
    entry.builtIn = false;

    if (!entry.isPatternValid(errorOut)) {
        return {};
    }

    if (const MaintenanceExclusion *dup = findDuplicate(entry.scope, entry.matchType, entry.pattern)) {
        if (errorOut) {
            *errorOut = QStringLiteral("An identical exclusion already exists (%1).").arg(dup->displayLabel(false));
        }
        return {};
    }

    if (entry.label.isEmpty()) {
        entry.label = entry.pattern.left(80);
    }
    entry.id = QStringLiteral("user:") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    entry.createdAtIso = nowIso();
    entry.hostOrigin = currentHostName();

    m_exclusions.prepend(entry);
    appendChange(QStringLiteral("added"),
                 entry.id,
                 QStringLiteral("[%1] %2 — %3").arg(scopeToKey(entry.scope), entry.label, entry.pattern));
    if (!filePath.isEmpty() && !save(filePath)) {
        m_exclusions.removeFirst();
        if (!m_changeLog.isEmpty() && m_changeLog.first().exclusionId == entry.id) {
            m_changeLog.removeFirst();
        }
        if (errorOut) {
            *errorOut = QStringLiteral("Could not save maintenance database to %1.").arg(filePath);
        }
        return {};
    }
    return entry.id;
}

void MaintenanceDatabase::detachAndPrecompile()
{
    m_exclusions.detach();
    for (MaintenanceExclusion &e : m_exclusions) {
        e.precompileRegex();
    }
}

bool MaintenanceDatabase::updateExclusion(const MaintenanceExclusion &updated,
                                          const QString &filePath,
                                          QString *errorOut)
{
    for (MaintenanceExclusion &e : m_exclusions) {
        if (e.id != updated.id) {
            continue;
        }
        if (e.builtIn) {
            e.enabled = updated.enabled;
            appendChange(e.enabled ? QStringLiteral("enabled") : QStringLiteral("disabled"),
                         e.id,
                         e.label);
            return filePath.isEmpty() ? true : save(filePath);
        }

        MaintenanceExclusion candidate = updated;
        candidate.pattern = candidate.pattern.trimmed();
        candidate.label = candidate.label.trimmed();
        candidate.reason = candidate.reason.trimmed();
        if (!candidate.isPatternValid(errorOut)) {
            return false;
        }
        if (const MaintenanceExclusion *dup =
                findDuplicate(candidate.scope, candidate.matchType, candidate.pattern, e.id)) {
            if (errorOut) {
                *errorOut = QStringLiteral("An identical exclusion already exists (%1).").arg(dup->displayLabel(false));
            }
            return false;
        }
        if (candidate.label.isEmpty()) {
            candidate.label = candidate.pattern.left(80);
        }

        e.scope = candidate.scope;
        e.matchType = candidate.matchType;
        e.pattern = candidate.pattern;
        e.label = candidate.label;
        e.reason = candidate.reason;
        e.enabled = candidate.enabled;
        if (!candidate.sectionHint.trimmed().isEmpty()) {
            e.sectionHint = candidate.sectionHint.trimmed();
        }
        if (!candidate.sampleLine.trimmed().isEmpty()) {
            e.sampleLine = candidate.sampleLine.trimmed();
        }
        if (!candidate.excludedItems.isEmpty()) {
            e.excludedItems.clear();
            appendUniqueExcludedItems(e.excludedItems, candidate.excludedItems);
        }
        appendChange(QStringLiteral("edited"),
                     e.id,
                     QStringLiteral("[%1] %2 — %3").arg(scopeToKey(e.scope), e.label, e.pattern));
        return filePath.isEmpty() ? true : save(filePath);
    }
    if (errorOut) {
        *errorOut = QStringLiteral("Exclusion not found.");
    }
    return false;
}

bool MaintenanceDatabase::setExclusionEnabled(const QString &id,
                                              bool enabled,
                                              const QString &filePath)
{
    for (MaintenanceExclusion &e : m_exclusions) {
        if (e.id == id) {
            if (e.enabled == enabled) {
                return true;
            }
            e.enabled = enabled;
            appendChange(enabled ? QStringLiteral("enabled") : QStringLiteral("disabled"),
                         e.id,
                         e.label);
            return filePath.isEmpty() ? true : save(filePath);
        }
    }
    return false;
}

bool MaintenanceDatabase::removeManualExclusion(const QString &id, const QString &filePath)
{
    for (int i = 0; i < m_exclusions.size(); ++i) {
        if (m_exclusions[i].id == id) {
            if (m_exclusions[i].builtIn) {
                return false;
            }
            const QString removedSummary =
                QStringLiteral("[%1] %2").arg(scopeToKey(m_exclusions[i].scope), m_exclusions[i].label);
            m_exclusions.removeAt(i);
            appendChange(QStringLiteral("removed"), id, removedSummary);
            return filePath.isEmpty() ? true : save(filePath);
        }
    }
    return false;
}

bool MaintenanceDatabase::resetBuiltInDefaults(bool clearManualExclusions, const QString &filePath)
{
    QVector<MaintenanceExclusion> preservedManual;
    if (!clearManualExclusions) {
        for (const MaintenanceExclusion &e : m_exclusions) {
            if (!e.builtIn) {
                preservedManual.append(e);
            }
        }
    }

    m_exclusions = preservedManual;
    m_exclusions.append(builtInDefaults());
    appendChange(QStringLiteral("reset_defaults"),
                 QString(),
                 clearManualExclusions
                     ? QStringLiteral("Reset built-in exclusions and cleared manual exclusions")
                     : QStringLiteral("Restored built-in exclusions to defaults"));
    return filePath.isEmpty() ? true : save(filePath);
}

bool MaintenanceDatabase::recordMatches(const QHash<QString, int> &hitsById,
                                        const QHash<QString, QString> &samplesById,
                                        const QString &filePath,
                                        const QHash<QString, QStringList> &itemsById)
{
    if (hitsById.isEmpty() && itemsById.isEmpty()) {
        return true;
    }
    const QString ts = nowIso();
    bool changed = false;
    for (MaintenanceExclusion &e : m_exclusions) {
        const int hits = hitsById.value(e.id, 0);
        const QStringList extraItems = itemsById.value(e.id);
        if (hits <= 0 && extraItems.isEmpty()) {
            continue;
        }
        if (hits > 0) {
            e.matchCount += hits;
            e.lastMatchedAtIso = ts;
        }
        if (!extraItems.isEmpty()) {
            appendUniqueExcludedItems(e.excludedItems, extraItems);
        }
        const QString sample = cleanDisplayLine(samplesById.value(e.id));
        if (!sample.isEmpty()) {
            e.sampleLine = sample;
            appendUniqueExcludedItems(e.excludedItems, {sample});
        } else if (e.sampleLine.isEmpty() && !e.excludedItems.isEmpty()) {
            e.sampleLine = e.excludedItems.first();
        }
        changed = true;
    }
    if (!changed) {
        return true;
    }
    return filePath.isEmpty() ? true : save(filePath);
}

bool MaintenanceDatabase::recordRun(const MaintenanceRunRecord &run,
                                    const MaintenanceHostProfile &profile,
                                    const QString &filePath)
{
    if (!profile.hostname.isEmpty() || !profile.kernel.isEmpty()) {
        m_hostProfile = profile;
        m_hostProfile.updatedAtIso = nowIso();
    }
    MaintenanceRunRecord rec = run;
    if (rec.timestampIso.isEmpty()) {
        rec.timestampIso = nowIso();
    }
    m_recentRuns.prepend(rec);
    while (m_recentRuns.size() > kMaxRecentRuns) {
        m_recentRuns.removeLast();
    }
    return filePath.isEmpty() ? true : save(filePath);
}
