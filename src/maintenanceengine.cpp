#include "maintenanceengine.h"

#include "apppathresolver.h"
#include "kderefreshengine.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QSysInfo>
#include <QThread>

#include <algorithm>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <utility>

namespace
{
QString readTrimmedFile(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }
    return QString::fromUtf8(f.readAll()).trimmed();
}

QString kernelRelease()
{
    struct utsname un {};
    if (::uname(&un) == 0) {
        return QString::fromLocal8Bit(un.release);
    }
    return QSysInfo::kernelVersion();
}

QString vendorNameForPciId(const QString &vendorHex)
{
    const QString low = vendorHex.trimmed().toLower();
    if (low == QLatin1String("0x8086")) {
        return QStringLiteral("Intel");
    }
    if (low == QLatin1String("0x1002")) {
        return QStringLiteral("AMD");
    }
    if (low == QLatin1String("0x10de")) {
        return QStringLiteral("NVIDIA");
    }
    if (low == QLatin1String("0x1af4")) {
        return QStringLiteral("VirtIO");
    }
    if (low == QLatin1String("0x15ad")) {
        return QStringLiteral("VMware");
    }
    if (low == QLatin1String("0x1234")) {
        return QStringLiteral("QEMU");
    }
    return vendorHex.trimmed();
}

QString stripTerminalControls(const QString &raw)
{
    static const QRegularExpression ctrlRe(
        QStringLiteral("\\x1b(?:\\[[0-9;?]*[A-Za-z]|\\][^\\x07\\x1b]*(?:\\x07|\\x1b\\\\))"));
    QString s = raw;
    s.remove(ctrlRe);
    return s;
}

const QSet<QString> &safeFlatpakCacheSubdirs()
{
    static const QSet<QString> dirs = {
        QStringLiteral("Cache"),
        QStringLiteral("Code Cache"),
        QStringLiteral("GPUCache"),
        QStringLiteral("DawnGraphiteCache"),
        QStringLiteral("DawnWebGPUCache"),
        QStringLiteral("GrShaderCache"),
        QStringLiteral("ShaderCache"),
        QStringLiteral("fontconfig"),
        QStringLiteral("mesa_shader_cache"),
        QStringLiteral("mesa_shader_cache_db"),
        QStringLiteral("thumbnails"),
        QStringLiteral("http-cache"),
        QStringLiteral("media-cache"),
    };
    return dirs;
}

struct UserProcessSnapshot {
    QHash<QString, QVector<int>> pidsByComm;
    QStringList cmdlines;

    bool hasComm(const QString &comm) const { return !pidsByComm.value(comm).isEmpty(); }
};

// Native zero-subprocess /proc scanner for the current user, replacing 8+ pgrep/ps forks.
UserProcessSnapshot scanUserProcesses(uid_t uid)
{
    UserProcessSnapshot snap;
    const QDir procDir(QStringLiteral("/proc"));
    const QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &name : entries) {
        bool okPid = false;
        const int pid = name.toInt(&okPid);
        if (!okPid || pid <= 0) {
            continue;
        }
        const QString base = QStringLiteral("/proc/") + name;
        struct stat st {};
        if (::stat(base.toLocal8Bit().constData(), &st) != 0 || st.st_uid != uid) {
            continue;
        }
        const QString comm = readTrimmedFile(base + QStringLiteral("/comm"));
        if (!comm.isEmpty()) {
            snap.pidsByComm[comm].append(pid);
        }
        QFile cf(base + QStringLiteral("/cmdline"));
        if (cf.open(QIODevice::ReadOnly)) {
            QByteArray raw = cf.readAll();
            if (!raw.isEmpty()) {
                raw.replace('\0', ' ');
                snap.cmdlines.append(QString::fromLocal8Bit(raw).trimmed());
            }
        }
    }
    return snap;
}

struct CmdResult {
    int exitCode = -1;
    QString stdOut;
    QString stdErr;
    bool timedOut = false;
    bool canceled = false;
    bool notFound = false;
};

struct RunContext {
    MaintenanceOptions opts;
    const MaintenanceDatabase &db;
    MaintenanceCallbacks cb;
    MaintenanceSummary summary;
    QString currentSection;
    bool sudoAvailable = false;
    bool hasCachedUserProcs = false;
    UserProcessSnapshot cachedUserProcs = {};
    bool hasCachedXbpsList = false;
    CmdResult cachedXbpsList = {};
    QHash<QString, MaintenanceSectionDelta> trackedSections = {};

    void runTrackedSection(const QString &key, const std::function<void()> &fn)
    {
        const int beforeOk = summary.okCount;
        const int beforeWarn = summary.warnCount;
        const int beforeCrit = summary.critCount;
        const int beforeExclCheck = summary.excludedCheckCount;
        const int beforeExclLog = summary.excludedLogCount;
        const int beforeExclXbps = summary.excludedXbpsCount;
        const QHash<QString, int> beforeHits = summary.exclusionHits;

        fn();

        MaintenanceSectionDelta delta;
        delta.sectionTitle = currentSection;
        delta.okCount = summary.okCount - beforeOk;
        delta.warnCount = summary.warnCount - beforeWarn;
        delta.critCount = summary.critCount - beforeCrit;
        delta.excludedCheckCount = summary.excludedCheckCount - beforeExclCheck;
        delta.excludedLogCount = summary.excludedLogCount - beforeExclLog;
        delta.excludedXbpsCount = summary.excludedXbpsCount - beforeExclXbps;
        for (auto it = summary.exclusionHits.constBegin(); it != summary.exclusionHits.constEnd(); ++it) {
            const int diff = it.value() - beforeHits.value(it.key(), 0);
            if (diff > 0) {
                delta.exclusionHits.insert(it.key(), diff);
            }
        }
        trackedSections.insert(key, delta);
    }

    bool sectionHadIssue(const QString &key) const
    {
        const auto it = trackedSections.constFind(key);
        return it != trackedSections.constEnd() && (it->warnCount > 0 || it->critCount > 0);
    }

    void rescanTrackedSection(const QString &key, const std::function<void()> &fn)
    {
        const auto it = trackedSections.constFind(key);
        if (it == trackedSections.constEnd()) {
            runTrackedSection(key, fn);
            return;
        }
        const MaintenanceSectionDelta prev = it.value();
        MaintenanceEngine::rollbackSectionDelta(summary, prev);
        if (cb.onReplaceSection && !prev.sectionTitle.isEmpty()) {
            cb.onReplaceSection(prev.sectionTitle);
        }
        notifyProgress();
        if (!prev.sectionTitle.isEmpty()) {
            log(MaintenanceLogLevel::Info,
                QCoreApplication::translate("MaintenanceEngine", "Re-scanning %1 after cleanup…")
                    .arg(prev.sectionTitle));
        }
        runTrackedSection(key, fn);
    }

    const UserProcessSnapshot &userProcesses()
    {
        if (!hasCachedUserProcs) {
            cachedUserProcs = scanUserProcesses(::getuid());
            hasCachedUserProcs = true;
        }
        return cachedUserProcs;
    }

    const CmdResult &xbpsQueryList()
    {
        if (!hasCachedXbpsList) {
            cachedXbpsList = runCmd(QStringLiteral("xbps-query"), {QStringLiteral("-l")});
            if (!cachedXbpsList.canceled) {
                hasCachedXbpsList = true;
            }
        }
        return cachedXbpsList;
    }

    void invalidateXbpsListCache()
    {
        hasCachedXbpsList = false;
    }

    bool isCanceled() const
    {
        return cb.cancelFlag && cb.cancelFlag->load(std::memory_order_relaxed);
    }

    void log(MaintenanceLogLevel lvl, const QString &line)
    {
        if (cb.onConsoleLog && !line.isEmpty()) {
            cb.onConsoleLog(lvl, line);
        }
    }

    void notifyProgress()
    {
        if (cb.onProgressSummary) {
            cb.onProgressSummary(summary.progressCounts());
        }
    }

    void section(const QString &title)
    {
        currentSection = title;
        log(MaintenanceLogLevel::Info, QStringLiteral("◆ ") + title);
        if (cb.onSection) {
            cb.onSection(title);
        }
    }

    void ok(const QString &msg)
    {
        summary.okCount++;
        log(MaintenanceLogLevel::Success, msg);
        if (cb.onEntry) {
            MaintenanceResultEntry e;
            e.section = currentSection;
            e.level = MaintenanceLevel::Ok;
            e.text = msg;
            e.rawText = msg;
            e.exclusionScope = ExclusionScope::Check;
            e.excludable = false;
            cb.onEntry(e);
        }
        notifyProgress();
    }

    void info(const QString &msg, bool excludable = false)
    {
        log(MaintenanceLogLevel::Info, msg);
        if (cb.onEntry) {
            MaintenanceResultEntry e;
            e.section = currentSection;
            e.level = MaintenanceLevel::Info;
            e.text = msg;
            e.rawText = msg;
            e.exclusionScope = ExclusionScope::Check;
            e.excludable = excludable;
            cb.onEntry(e);
        }
    }

    void recordExcludedSample(const QString &id, const QString &line)
    {
        const QString clean = MaintenanceDatabase::cleanDisplayLine(line);
        if (id.isEmpty() || clean.isEmpty()) {
            return;
        }
        QStringList &list = summary.exclusionSampleLists[id];
        if (!list.contains(clean) && list.size() < 100) {
            list.append(clean);
        }
    }

    void emitCheckIssue(MaintenanceLevel level, const QString &msg, const QString &rawForMatch = QString())
    {
        const QString matchTarget = rawForMatch.isEmpty() ? msg : rawForMatch;
        if (const MaintenanceExclusion *excl =
                db.findMatchingExclusion(ExclusionScope::Check, matchTarget)) {
            summary.excludedCheckCount++;
            summary.exclusionHits[excl->id] = summary.exclusionHits.value(excl->id, 0) + 1;
            if (!summary.exclusionSamples.contains(excl->id)) {
                summary.exclusionSamples.insert(excl->id, matchTarget);
            }
            recordExcludedSample(excl->id, matchTarget);
            summary.suppressedFindings.append(
                {currentSection, level, msg, matchTarget, ExclusionScope::Check, excl->id});
            log(MaintenanceLogLevel::Detail,
                QStringLiteral("[EXCL] %1 (%2)").arg(msg, excl->label));
            if (opts.showExcluded) {
                if (cb.onEntry) {
                    MaintenanceResultEntry e;
                    e.section = currentSection;
                    e.level = MaintenanceLevel::Excluded;
                    e.text = QCoreApplication::translate("MaintenanceEngine", "%1 (excluded: %2)").arg(msg, excl->label);
                    e.rawText = matchTarget;
                    e.exclusionScope = ExclusionScope::Check;
                    e.matchedExclusionId = excl->id;
                    e.excludable = false;
                    cb.onEntry(e);
                }
            }
            notifyProgress();
            return;
        }

        if (level == MaintenanceLevel::Warn) {
            summary.warnCount++;
            log(MaintenanceLogLevel::Warning, msg);
        } else {
            summary.critCount++;
            log(MaintenanceLogLevel::Error, msg);
        }

        if (cb.onEntry) {
            MaintenanceResultEntry e;
            e.section = currentSection;
            e.level = level;
            e.text = msg;
            e.rawText = matchTarget;
            e.exclusionScope = ExclusionScope::Check;
            e.excludable = true;
            cb.onEntry(e);
        }
        notifyProgress();
    }

    void warn(const QString &msg, const QString &rawForMatch = QString())
    {
        emitCheckIssue(MaintenanceLevel::Warn, msg, rawForMatch);
    }

    void crit(const QString &msg, const QString &rawForMatch = QString())
    {
        emitCheckIssue(MaintenanceLevel::Crit, msg, rawForMatch);
    }

    void detail(const QString &text,
                const QString &rawText = QString(),
                ExclusionScope scope = ExclusionScope::Check,
                bool excludable = false,
                const QString &matchedExclusionId = QString())
    {
        log(MaintenanceLogLevel::Detail, QStringLiteral("• ") + text);
        if (cb.onDetail) {
            cb.onDetail(text, rawText.isEmpty() ? text : rawText, scope, excludable, matchedExclusionId);
        }
    }

    bool canUseSudo() const
    {
        if (::geteuid() == 0) {
            return true;
        }
        return !opts.noSudo && sudoAvailable;
    }

    bool confirm(const QString &question, bool defaultYes = false)
    {
        if (isCanceled()) {
            return false;
        }
        if (opts.dryRun) {
            return true;
        }
        if (opts.assumeYes) {
            log(MaintenanceLogLevel::Detail,
                QStringLiteral("? %1 -> Yes (--yes)").arg(question));
            return true;
        }
        if (!cb.onConfirm) {
            return defaultYes;
        }
        const bool answer = cb.onConfirm(question, defaultYes);
        log(MaintenanceLogLevel::Detail,
            QStringLiteral("? %1 -> %2").arg(question, answer ? QStringLiteral("Yes") : QStringLiteral("No")));
        return answer;
    }

    CmdResult runCmd(const QString &program,
                     const QStringList &args,
                     bool useSudo = false,
                     int timeoutMs = 30000)
    {
        CmdResult res;
        if (isCanceled()) {
            res.canceled = true;
            return res;
        }

        QString actualProg = program;
        QStringList actualArgs = args;
        bool writePassword = false;

        if (useSudo && ::geteuid() != 0) {
            if (!canUseSudo()) {
                res.exitCode = 126;
                res.stdErr = QStringLiteral("sudo unavailable");
                return res;
            }
            const QString sudoPath = QStandardPaths::findExecutable(QStringLiteral("sudo"));
            if (sudoPath.isEmpty()) {
                res.exitCode = 127;
                res.notFound = true;
                res.stdErr = QStringLiteral("sudo not found");
                return res;
            }
            actualProg = sudoPath;
            if (!opts.sudoPassword.isEmpty()) {
                actualArgs = QStringList{QStringLiteral("-S"), QStringLiteral("-p"), QString(), program} + args;
                writePassword = true;
            } else {
                actualArgs = QStringList{QStringLiteral("-n"), program} + args;
            }
        } else if (!program.startsWith(QLatin1Char('/'))) {
            const QString resolved = QStandardPaths::findExecutable(program);
            if (resolved.isEmpty()) {
                res.exitCode = 127;
                res.notFound = true;
                res.stdErr = QStringLiteral("command not found: ") + program;
                return res;
            }
            actualProg = resolved;
        }

        QProcess proc;
        proc.start(actualProg, actualArgs);
        if (!proc.waitForStarted(5000)) {
            res.exitCode = 127;
            res.stdErr = proc.errorString();
            return res;
        }

        if (writePassword) {
            QByteArray pw = opts.sudoPassword.toUtf8();
            pw.append('\n');
            proc.write(pw);
            pw.fill('\0');
            proc.closeWriteChannel();
        } else {
            proc.closeWriteChannel();
        }

        QElapsedTimer elapsed;
        elapsed.start();
        while (proc.state() != QProcess::NotRunning) {
            if (isCanceled()) {
                proc.terminate();
                if (!proc.waitForFinished(1500)) {
                    proc.kill();
                    proc.waitForFinished(1000);
                }
                res.canceled = true;
                return res;
            }
            if (proc.waitForFinished(100)) {
                break;
            }
            if (timeoutMs > 0 && elapsed.elapsed() >= timeoutMs) {
                proc.terminate();
                if (!proc.waitForFinished(1500)) {
                    proc.kill();
                    proc.waitForFinished(1000);
                }
                res.timedOut = true;
                res.exitCode = 124;
                res.stdErr = QStringLiteral("timed out after %1s").arg(timeoutMs / 1000);
                return res;
            }
        }

        res.exitCode = (proc.exitStatus() == QProcess::NormalExit) ? proc.exitCode() : -1;
        res.stdOut = QString::fromUtf8(proc.readAllStandardOutput());
        res.stdErr = QString::fromUtf8(proc.readAllStandardError());
        return res;
    }

    CmdResult runStreamCmd(const QString &program,
                           const QStringList &args,
                           bool useSudo,
                           int timeoutMs,
                           const std::function<void(const QString &)> &onLine)
    {
        CmdResult res;
        if (isCanceled()) {
            res.canceled = true;
            return res;
        }

        QString actualProg = program;
        QStringList actualArgs = args;
        bool writePassword = false;

        const QString stdbufPath = QStandardPaths::findExecutable(QStringLiteral("stdbuf"));
        QStringList innerCmd;
        if (!stdbufPath.isEmpty()) {
            innerCmd << stdbufPath << QStringLiteral("-oL") << program << args;
        } else {
            innerCmd << program << args;
        }

        if (useSudo && ::geteuid() != 0) {
            if (!canUseSudo()) {
                res.exitCode = 126;
                res.stdErr = QStringLiteral("sudo unavailable");
                return res;
            }
            const QString sudoPath = QStandardPaths::findExecutable(QStringLiteral("sudo"));
            if (sudoPath.isEmpty()) {
                res.exitCode = 127;
                res.notFound = true;
                res.stdErr = QStringLiteral("sudo not found");
                return res;
            }
            actualProg = sudoPath;
            if (!opts.sudoPassword.isEmpty()) {
                actualArgs = QStringList{QStringLiteral("-S"), QStringLiteral("-p"), QString()} + innerCmd;
                writePassword = true;
            } else {
                actualArgs = QStringList{QStringLiteral("-n")} + innerCmd;
            }
        } else {
            actualProg = innerCmd.first();
            actualArgs = innerCmd.mid(1);
            if (!actualProg.startsWith(QLatin1Char('/'))) {
                const QString resolved = QStandardPaths::findExecutable(actualProg);
                if (resolved.isEmpty()) {
                    res.exitCode = 127;
                    res.notFound = true;
                    res.stdErr = QStringLiteral("command not found: ") + program;
                    return res;
                }
                actualProg = resolved;
            }
        }

        QProcess proc;
        proc.setProcessChannelMode(QProcess::MergedChannels);
        proc.start(actualProg, actualArgs);
        if (!proc.waitForStarted(5000)) {
            res.exitCode = 127;
            res.stdErr = proc.errorString();
            return res;
        }

        if (writePassword) {
            QByteArray pw = opts.sudoPassword.toUtf8();
            pw.append('\n');
            proc.write(pw);
            pw.fill('\0');
            proc.closeWriteChannel();
        } else {
            proc.closeWriteChannel();
        }

        QByteArray buf;
        QStringList collected;

        auto emitRaw = [&](const QByteArray &rawBytes) {
            QString text = QString::fromUtf8(rawBytes);
            if (text.contains(QLatin1Char('\r'))) {
                const QStringList parts = text.split(QLatin1Char('\r'), Qt::SkipEmptyParts);
                text = parts.isEmpty() ? QString() : parts.last();
            }
            const QString clean = stripTerminalControls(text).trimmed();
            if (clean.isEmpty()) {
                return;
            }
            collected.append(clean);
            if (onLine) {
                onLine(clean);
            }
        };

        auto drain = [&]() {
            const QByteArray chunk = proc.readAllStandardOutput();
            if (!chunk.isEmpty()) {
                buf.append(chunk);
                int nl = -1;
                while ((nl = buf.indexOf('\n')) >= 0) {
                    const QByteArray lineBytes = buf.left(nl);
                    buf.remove(0, nl + 1);
                    emitRaw(lineBytes);
                }
            }
        };

        QElapsedTimer elapsed;
        elapsed.start();
        while (proc.state() != QProcess::NotRunning) {
            if (isCanceled()) {
                proc.terminate();
                if (!proc.waitForFinished(1500)) {
                    proc.kill();
                    proc.waitForFinished(1000);
                }
                res.canceled = true;
                return res;
            }
            proc.waitForReadyRead(100);
            drain();
            if (timeoutMs > 0 && elapsed.elapsed() >= timeoutMs) {
                proc.terminate();
                if (!proc.waitForFinished(1500)) {
                    proc.kill();
                    proc.waitForFinished(1000);
                }
                res.timedOut = true;
                res.exitCode = 124;
                res.stdOut = collected.join(QLatin1Char('\n'));
                res.stdErr = QStringLiteral("timed out after %1s").arg(timeoutMs / 1000);
                return res;
            }
        }
        drain();
        if (!buf.isEmpty()) {
            emitRaw(buf);
            buf.clear();
        }

        res.exitCode = (proc.exitStatus() == QProcess::NormalExit) ? proc.exitCode() : -1;
        res.stdOut = collected.join(QLatin1Char('\n'));
        return res;
    }
};

// ---------------------------------------------------------------------------
// Diagnostic Checks (Universal Void Linux + KDE Plasma 6)
// ---------------------------------------------------------------------------

void checkKernelAndHardware(RunContext &ctx)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "Kernel, Boot & Hardware"));

    const QString kver = kernelRelease();
    const QString arch = QSysInfo::currentCpuArchitecture();
    ctx.info(QCoreApplication::translate("MaintenanceEngine", "Running kernel: %1 (%2)").arg(kver, arch));

    // Verify initramfs exists for the currently running kernel (catches interrupted upgrades / full /boot)
    const QString initramfsPath = QStringLiteral("/boot/initramfs-%1.img").arg(kver);
    const QFileInfo initramfsFi(initramfsPath);
    if (initramfsFi.exists() && initramfsFi.size() > 0) {
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Initramfs image present for running kernel (%1, %2)")
                   .arg(initramfsFi.fileName(), MaintenanceEngine::formatBytes(initramfsFi.size())));
    } else if (QDir(QStringLiteral("/boot")).exists()) {
        ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Missing or empty initramfs for running kernel (%1) — regenerate via Quick update or 'xbps-reconfigure -f'")
                     .arg(initramfsPath));
    }

    // Check if a newer kernel is installed on disk than what is currently booted (reboot recommended)
    const CmdResult &xbpsList = ctx.xbpsQueryList();
    QStringList modEntries;
    for (const QString &modRoot : {QStringLiteral("/lib/modules"), QStringLiteral("/usr/lib/modules")}) {
        const QDir d(modRoot);
        if (d.exists()) {
            modEntries.append(d.entryList(QDir::Dirs | QDir::NoDotAndDotDot));
        }
    }
    const QDir bootDirObj(QStringLiteral("/boot"));
    const QStringList bootFiles = bootDirObj.exists()
        ? bootDirObj.entryList({QStringLiteral("vmlinuz-*")}, QDir::Files)
        : QStringList();
    const bool hasReconf = !QStandardPaths::findExecutable(QStringLiteral("xbps-reconfigure")).isEmpty();
    const bool hasDracut = !QStandardPaths::findExecutable(QStringLiteral("dracut")).isEmpty();
    const QVector<InstalledKernelInfo> installedKernels = MaintenanceEngine::detectInstalledKernelsFromData(
        kver, modEntries, bootFiles, xbpsList.exitCode == 0 ? xbpsList.stdOut : QString(), hasReconf, hasDracut);
    if (installedKernels.size() >= 2 && installedKernels[0].isRunning) {
        const QString &newestOther = installedKernels[1].kver;
        // detectInstalledKernels() places running kernel at index 0 and remaining sorted newest-first
        auto parseTuple = [](const QString &v) {
            QVector<int> nums;
            static const QRegularExpression numRe(QStringLiteral("\\d+"));
            auto it = numRe.globalMatch(v);
            while (it.hasNext()) {
                nums.append(it.next().captured(0).toInt());
            }
            return nums;
        };
        const QVector<int> runTuple = parseTuple(kver);
        const QVector<int> newTuple = parseTuple(newestOther);
        bool newerAvailable = false;
        const int n = qMax(runTuple.size(), newTuple.size());
        for (int i = 0; i < n; ++i) {
            const int rv = i < runTuple.size() ? runTuple[i] : 0;
            const int nv = i < newTuple.size() ? newTuple[i] : 0;
            if (nv != rv) {
                newerAvailable = (nv > rv);
                break;
            }
        }
        if (newerAvailable) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Newer kernel installed (%1) than currently running (%2) — reboot recommended to activate it")
                         .arg(newestOther, kver));
        }
    }

    // CPU microcode check on bare metal (Void Handbook: intel-ucode / linux-firmware-amd)
    // Reuse cached xbps-query -l output instead of forking an extra subprocess.
    const QString cpuInfo = readTrimmedFile(QStringLiteral("/proc/cpuinfo"));
    const bool isHypervisor = cpuInfo.contains(QStringLiteral("hypervisor"));
    if (!isHypervisor && xbpsList.exitCode == 0) {
        auto hasXbpsPkg = [&](const QString &pkgName) {
            const QString prefix = QStringLiteral(" ") + pkgName + QLatin1Char('-');
            for (const QString &ln : xbpsList.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                if (ln.contains(prefix)) {
                    return true;
                }
            }
            return false;
        };
        if (cpuInfo.contains(QStringLiteral("GenuineIntel"))) {
            if (hasXbpsPkg(QStringLiteral("intel-ucode"))) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Intel CPU microcode package installed (intel-ucode)"));
            } else {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Intel CPU detected without 'intel-ucode' package (Void Handbook recommends installing from void-repo-nonfree)"));
            }
        } else if (cpuInfo.contains(QStringLiteral("AuthenticAMD"))) {
            if (hasXbpsPkg(QStringLiteral("linux-firmware-amd"))) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "AMD CPU/GPU firmware & microcode installed (linux-firmware-amd)"));
            } else {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "AMD CPU detected without 'linux-firmware-amd' package"));
            }
        }
    }

    // Adaptive NVIDIA DRM modeset check (only when nvidia_drm module is loaded)
    if (QFileInfo::exists(QStringLiteral("/sys/module/nvidia_drm"))) {
        const QString modesetParam = readTrimmedFile(QStringLiteral("/sys/module/nvidia_drm/parameters/modeset"));
        const QString cmdline = readTrimmedFile(QStringLiteral("/proc/cmdline"));
        if (modesetParam == QLatin1String("Y") || modesetParam == QLatin1String("1")
            || cmdline.contains(QStringLiteral("nvidia_drm.modeset=1"))) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "NVIDIA DRM kernel modesetting active (nvidia_drm.modeset=1)"));
        } else {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "NVIDIA driver loaded without DRM modesetting (set nvidia_drm.modeset=1 for Wayland)"));
        }
    }

    if (!QStandardPaths::findExecutable(QStringLiteral("vkpurge")).isEmpty()) {
        const CmdResult vk = ctx.runCmd(QStringLiteral("vkpurge"), {QStringLiteral("list")});
        if (vk.canceled) {
            return;
        }
        QStringList oldKernels;
        for (const QString &ln : vk.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString t = ln.trimmed();
            if (!t.isEmpty()) {
                oldKernels.append(t);
            }
        }
        if (!oldKernels.isEmpty()) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "%1 old kernel(s) pending cleanup: %2 (use Clean mode to remove)")
                         .arg(oldKernels.size())
                         .arg(oldKernels.join(QStringLiteral(", "))));
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "No old kernels pending in vkpurge"));
        }
    }

    // Optional MSI EC sensors (if running on MSI laptop with msi_ec loaded)
    const QString msiEcDir = QStringLiteral("/sys/devices/platform/msi-ec");
    bool reportedCpuTemp = false;
    if (QFileInfo(msiEcDir).isDir()) {
        const QString shift = readTrimmedFile(msiEcDir + QStringLiteral("/shift_mode"));
        const QString fan = readTrimmedFile(msiEcDir + QStringLiteral("/fan_mode"));
        const QString cpuT = readTrimmedFile(msiEcDir + QStringLiteral("/cpu/realtime_temperature"));
        const QString gpuT = readTrimmedFile(msiEcDir + QStringLiteral("/gpu/realtime_temperature"));
        const QString cpuRpm = readTrimmedFile(msiEcDir + QStringLiteral("/cpu/realtime_fan_speed"));
        const QString gpuRpm = readTrimmedFile(msiEcDir + QStringLiteral("/gpu/realtime_fan_speed"));
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "msi_ec active: shift=%1, fan=%2 | CPU %3°C (%4 RPM) · GPU %5°C (%6 RPM)")
                   .arg(shift.isEmpty() ? QStringLiteral("?") : shift,
                        fan.isEmpty() ? QStringLiteral("?") : fan,
                        cpuT.isEmpty() ? QStringLiteral("?") : cpuT,
                        cpuRpm.isEmpty() ? QStringLiteral("?") : cpuRpm,
                        gpuT.isEmpty() ? QStringLiteral("?") : gpuT,
                        gpuRpm.isEmpty() ? QStringLiteral("?") : gpuRpm));
        reportedCpuTemp = true;
        bool okInt = false;
        if (const int v = cpuT.toInt(&okInt); okInt && v >= 88) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Elevated CPU temperature: %1°C").arg(v));
        }
        if (const int v = gpuT.toInt(&okInt); okInt && v >= 88) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Elevated GPU temperature: %1°C").arg(v));
        }
    }

    // Universal Linux hwmon thermal sensors (works on Intel/AMD desktops & laptops)
    if (!reportedCpuTemp) {
        QDir hwmonRoot(QStringLiteral("/sys/class/hwmon"));
        int maxCpuTempC = -1;
        QString maxCpuSource;
        for (const QString &entry : hwmonRoot.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            const QString dirPath = hwmonRoot.filePath(entry);
            const QString name = readTrimmedFile(dirPath + QStringLiteral("/name"));
            if (name != QLatin1String("coretemp") && name != QLatin1String("k10temp")
                && name != QLatin1String("zenpower") && name != QLatin1String("cpu_thermal")
                && name != QLatin1String("acpitz")) {
                continue;
            }
            const QDir d(dirPath);
            for (const QString &tf : d.entryList({QStringLiteral("temp*_input")}, QDir::Files)) {
                bool okNum = false;
                const int milliC = readTrimmedFile(d.filePath(tf)).toInt(&okNum);
                if (okNum && milliC > 0 && milliC < 150000) {
                    const int c = milliC / 1000;
                    if (c > maxCpuTempC) {
                        maxCpuTempC = c;
                        maxCpuSource = name;
                    }
                }
            }
        }
        if (maxCpuTempC >= 0) {
            if (maxCpuTempC >= 88) {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Elevated CPU thermal sensor (%1): %2°C").arg(maxCpuSource).arg(maxCpuTempC));
            } else {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "CPU thermal sensor (%1): %2°C").arg(maxCpuSource).arg(maxCpuTempC));
            }
        }
    }

    // Universal laptop battery inspection (auto-discovers BAT0, BAT1, etc.; skipped on desktops)
    QDir psDir(QStringLiteral("/sys/class/power_supply"));
    const QStringList batteries = psDir.entryList({QStringLiteral("BAT*")}, QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QString &batName : batteries) {
        const QString batPath = psDir.filePath(batName);
        const QString cap = readTrimmedFile(batPath + QStringLiteral("/capacity"));
        const QString status = readTrimmedFile(batPath + QStringLiteral("/status"));
        QString fullStr = readTrimmedFile(batPath + QStringLiteral("/charge_full"));
        QString designStr = readTrimmedFile(batPath + QStringLiteral("/charge_full_design"));
        if (fullStr.isEmpty() || designStr.isEmpty()) {
            fullStr = readTrimmedFile(batPath + QStringLiteral("/energy_full"));
            designStr = readTrimmedFile(batPath + QStringLiteral("/energy_full_design"));
        }
        QString healthPart;
        double healthPct = -1.0;
        bool okF = false, okD = false;
        const double fullVal = fullStr.toDouble(&okF);
        const double designVal = designStr.toDouble(&okD);
        if (okF && okD && designVal > 0.0) {
            healthPct = (fullVal / designVal) * 100.0;
            healthPart = QCoreApplication::translate("MaintenanceEngine", ", health %1%").arg(QString::number(healthPct, 'f', 1));
        }

        const QString startTh = readTrimmedFile(batPath + QStringLiteral("/charge_control_start_threshold"));
        const QString endTh = readTrimmedFile(batPath + QStringLiteral("/charge_control_end_threshold"));
        QString threshPart;
        if (!startTh.isEmpty() && !endTh.isEmpty()) {
            threshPart = QCoreApplication::translate("MaintenanceEngine", ", charge threshold %1%–%2%").arg(startTh, endTh);
        }

        const QString msg = QCoreApplication::translate("MaintenanceEngine", "Battery %1: %2% (%3%4)%5")
                                .arg(batName,
                                     cap.isEmpty() ? QStringLiteral("?") : cap,
                                     status.isEmpty() ? QStringLiteral("?") : status,
                                     healthPart,
                                     threshPart);
        if (healthPct >= 0.0 && healthPct < 70.0) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Low battery health on %1 (%2%)").arg(batName, QString::number(healthPct, 'f', 1)));
        }
        ctx.ok(msg);
    }
}

void checkServicesAndSecurity(RunContext &ctx)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "runit Services, Firewall & Clock"));

    const QDir svcDir(QStringLiteral("/var/service"));
    if (!svcDir.exists()) {
        ctx.crit(QCoreApplication::translate("MaintenanceEngine", "/var/service does not exist (not a standard runit Void Linux host)"));
        return;
    }

    const QStringList allEntries = svcDir.entryList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::System, QDir::Name);
    QStringList entries;
    QStringList brokenLinks;
    QSet<QString> present;
    for (const QString &s : allEntries) {
        const QString full = svcDir.filePath(s);
        const QFileInfo fi(full);
        if (fi.isSymLink() && !QFileInfo::exists(fi.symLinkTarget())) {
            brokenLinks.append(s);
            continue;
        }
        if (fi.isDir()) {
            entries.append(s);
            present.insert(s);
        }
    }

    if (!brokenLinks.isEmpty()) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Broken symlink(s) in /var/service: %1")
                     .arg(brokenLinks.join(QStringLiteral(", "))));
    }

    // Void Linux Handbook allows elogind either D-Bus activated or enabled in /var/service
    if (present.contains(QStringLiteral("elogind"))) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "elogind service is explicitly enabled in /var/service (sv status will verify it is running cleanly)"));
    } else if (QFileInfo::exists(QStringLiteral("/usr/libexec/elogind/elogind"))
               || !QStandardPaths::findExecutable(QStringLiteral("loginctl")).isEmpty()) {
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "elogind configured for on-demand activation via dbus"));
    }

    // Essential core services for Void Linux + KDE Plasma
    if (!present.contains(QStringLiteral("dbus"))) {
        ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Core service 'dbus' is not enabled in /var/service"));
    }
    if (!present.contains(QStringLiteral("udevd"))) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Core service 'udevd' is not enabled in /var/service"));
    }
    const bool hasNetworkSvc = present.contains(QStringLiteral("NetworkManager"))
        || present.contains(QStringLiteral("dhcpcd"))
        || present.contains(QStringLiteral("iwd"))
        || present.contains(QStringLiteral("connmand"))
        || present.contains(QStringLiteral("wicd"));
    if (!hasNetworkSvc) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "No standard networking service (NetworkManager, dhcpcd, iwd, connmand) enabled in /var/service"));
    }

    // Void Handbook / r/voidlinux: detect conflicting network managers running simultaneously
    if (present.contains(QStringLiteral("NetworkManager"))) {
        QStringList netConflicts;
        for (const QString &conflict : {QStringLiteral("dhcpcd"), QStringLiteral("wpa_supplicant"),
                                        QStringLiteral("wicd"), QStringLiteral("connmand")}) {
            if (present.contains(conflict)) {
                netConflicts.append(conflict);
            }
        }
        if (!netConflicts.isEmpty()) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Conflicting networking service(s) enabled alongside NetworkManager: %1 (remove from /var/service to avoid dropped connections)")
                         .arg(netConflicts.join(QStringLiteral(", "))));
        }
    }

    // Void Handbook: verify socklog pairing (socklog-unix + nanoklogd) and detect multiple syslog daemons
    QStringList syslogs;
    for (const QString &sl : {QStringLiteral("socklog-unix"), QStringLiteral("rsyslogd"),
                              QStringLiteral("syslog-ng"), QStringLiteral("metalog")}) {
        if (present.contains(sl)) {
            syslogs.append(sl);
        }
    }
    if (syslogs.size() > 1) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Multiple syslog daemons enabled simultaneously in /var/service: %1")
                     .arg(syslogs.join(QStringLiteral(", "))));
    } else if (present.contains(QStringLiteral("socklog-unix")) && !present.contains(QStringLiteral("nanoklogd"))) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "socklog-unix is enabled without nanoklogd (kernel logs will not be captured into /var/log/socklog)"));
    } else if (syslogs.isEmpty()) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "No syslog daemon enabled in /var/service (Void Handbook recommends installing 'socklog-void')"));
    }

    if (ctx.canUseSudo()) {
        QStringList svArgs = {QStringLiteral("status")};
        for (const QString &s : entries) {
            svArgs.append(svcDir.filePath(s));
        }
        const CmdResult sv = ctx.runCmd(QStringLiteral("sv"), svArgs, true);
        if (sv.canceled) {
            return;
        }
        QStringList downSvcs;
        for (const QString &ln : sv.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString t = ln.trimmed();
            if (!t.isEmpty() && !t.startsWith(QStringLiteral("run:"))) {
                downSvcs.append(t);
            }
        }
        if (!downSvcs.isEmpty()) {
            for (const QString &d : downSvcs) {
                ctx.crit(QCoreApplication::translate("MaintenanceEngine", "runit service not running: %1").arg(d));
            }
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "All enabled runit services running (%1 active)").arg(present.size()));
        }

        // Adaptive firewall check
        if (present.contains(QStringLiteral("ufw")) && !QStandardPaths::findExecutable(QStringLiteral("ufw")).isEmpty()) {
            const CmdResult ufw = ctx.runCmd(QStringLiteral("ufw"), {QStringLiteral("status")}, true);
            if (ufw.canceled) {
                return;
            }
            if (ufw.stdOut.contains(QStringLiteral("Status: active"))) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "UFW firewall active"));
            } else {
                const QString detail = ufw.stdOut.trimmed().isEmpty() ? ufw.stdErr.trimmed() : ufw.stdOut.trimmed();
                ctx.crit(QCoreApplication::translate("MaintenanceEngine", "UFW firewall inactive or errored: %1").arg(detail));
            }
        } else if (present.contains(QStringLiteral("firewalld")) || present.contains(QStringLiteral("nftables"))) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Firewall service enabled (%1)")
                       .arg(present.contains(QStringLiteral("firewalld")) ? QStringLiteral("firewalld")
                                                                          : QStringLiteral("nftables")));
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "No managed firewall service enabled in /var/service (ufw/firewalld/nftables)"));
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "No-sudo mode: %1 service(s) present in /var/service (enable sudo to verify sv/firewall status)")
                     .arg(present.size()));
    }

    // Adaptive time synchronization check
    if (!QStandardPaths::findExecutable(QStringLiteral("chronyc")).isEmpty() && present.contains(QStringLiteral("chronyd"))) {
        const CmdResult ch = ctx.runCmd(QStringLiteral("chronyc"), {QStringLiteral("tracking")});
        if (ch.exitCode == 0 && ch.stdOut.contains(QStringLiteral("Leap status     : Normal"))) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "chronyd time synchronization healthy"));
        } else if (ch.exitCode == 0) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "chronyd active but not yet fully synchronized"));
        }
    } else if (present.contains(QStringLiteral("ntpd")) || present.contains(QStringLiteral("openntpd"))) {
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "NTP time synchronization service enabled"));
    }
}

void checkDkmsGpuAndSession(RunContext &ctx, bool verboseGpu)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "DKMS, GPU & Session"));

    const QString kver = kernelRelease();

    // Adaptive DKMS check: verifies every registered DKMS module for the running kernel
    if (!QStandardPaths::findExecutable(QStringLiteral("dkms")).isEmpty()) {
        const CmdResult dkms = ctx.runCmd(QStringLiteral("dkms"), {QStringLiteral("status")});
        if (dkms.canceled) {
            return;
        }
        const QStringList lines = dkms.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        QHash<QString, QStringList> byModule;
        for (const QString &raw : lines) {
            const QString ln = raw.trimmed();
            if (ln.isEmpty()) {
                continue;
            }
            const QString mod = ln.section(QLatin1Char('/'), 0, 0).trimmed();
            if (!mod.isEmpty()) {
                byModule[mod].append(ln);
            }
        }
        if (byModule.isEmpty()) {
            if (verboseGpu) {
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "DKMS installed with no registered out-of-tree modules"));
            }
        } else {
            QStringList mods = byModule.keys();
            mods.sort();
            for (const QString &mod : mods) {
                const QStringList &modLines = byModule[mod];
                QString matchedLine;
                for (const QString &ml : modLines) {
                    if (ml.contains(kver) && ml.contains(QStringLiteral("installed"), Qt::CaseInsensitive)) {
                        matchedLine = ml;
                        break;
                    }
                }
                if (!matchedLine.isEmpty()) {
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "DKMS %1: %2").arg(mod, matchedLine));
                } else {
                    ctx.crit(QCoreApplication::translate("MaintenanceEngine", "DKMS %1 not installed for kernel %2: %3")
                                 .arg(mod, kver, modLines.join(QStringLiteral("; "))));
                }
            }
        }
    }

    // Universal DRM GPU discovery (Intel, AMD, NVIDIA, hybrid Optimus/PRIME, VirtIO, etc.)
    QDir drmDir(QStringLiteral("/sys/class/drm"));
    static const QRegularExpression cardRe(QStringLiteral("^card\\d+$"));
    int detectedGpus = 0;
    for (const QString &entry : drmDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name)) {
        if (!cardRe.match(entry).hasMatch()) {
            continue;
        }
        const QString devPath = drmDir.filePath(entry) + QStringLiteral("/device");
        const QString vendor = vendorNameForPciId(readTrimmedFile(devPath + QStringLiteral("/vendor")));
        const QFileInfo drvLink(devPath + QStringLiteral("/driver"));
        const QString driver = drvLink.isSymLink() ? QFileInfo(drvLink.symLinkTarget()).fileName() : QString();
        if (vendor.isEmpty() && driver.isEmpty()) {
            continue;
        }
        ++detectedGpus;
        const QString gpuLabel = driver.isEmpty()
            ? QStringLiteral("%1 (%2)").arg(vendor, entry)
            : QStringLiteral("%1 [%2] (%3)").arg(vendor.isEmpty() ? QStringLiteral("GPU") : vendor, driver, entry);
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "DRM GPU detected: %1").arg(gpuLabel));
    }

    QDir devDri(QStringLiteral("/dev/dri"));
    const QStringList renderNodes = devDri.entryList({QStringLiteral("renderD*")}, QDir::System, QDir::Name);
    if (!renderNodes.isEmpty()) {
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "DRI render nodes available: %1").arg(renderNodes.join(QStringLiteral(", "))));
    } else if (detectedGpus > 0) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "No /dev/dri/renderD* nodes detected"));
    }

    // Optional NVIDIA telemetry via nvidia-smi (runs cleanly only if installed & NVIDIA active)
    if (!QStandardPaths::findExecutable(QStringLiteral("nvidia-smi")).isEmpty()
        && QFileInfo::exists(QStringLiteral("/sys/module/nvidia"))) {
        const CmdResult q = ctx.runCmd(
            QStringLiteral("nvidia-smi"),
            {QStringLiteral("--query-gpu=name,driver_version,temperature.gpu,power.draw,enforced.power.limit,memory.used,memory.total,utilization.gpu"),
             QStringLiteral("--format=csv,noheader,nounits")});
        if (q.canceled) {
            return;
        }
        if (q.exitCode == 0 && !q.stdOut.trimmed().isEmpty()) {
            const QStringList rows = q.stdOut.trimmed().split(QLatin1Char('\n'), Qt::SkipEmptyParts);
            for (const QString &row : rows) {
                const QStringList parts = row.split(QLatin1Char(','));
                if (parts.size() >= 8) {
                    const QString name = parts[0].trimmed();
                    const QString drv = parts[1].trimmed();
                    const QString temp = parts[2].trimmed();
                    const QString pwr = parts[3].trimmed();
                    const QString plim = parts[4].trimmed();
                    const QString mused = parts[5].trimmed();
                    const QString mtot = parts[6].trimmed();
                    const QString util = parts[7].trimmed();
                    const QString pwrStr = (!plim.isEmpty() && !plim.contains(QStringLiteral("N/A")))
                        ? QStringLiteral("%1/%2 W").arg(pwr, plim)
                        : QStringLiteral("%1 W").arg(pwr);
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "%1 (NVIDIA %2): %3°C, %4, VRAM %5/%6 MiB, util %7%")
                               .arg(name, drv, temp, pwrStr, mused, mtot, util));
                    bool okTemp = false;
                    if (const double t = temp.toDouble(&okTemp); okTemp && t >= 85.0) {
                        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "%1 running hot: %2°C").arg(name, temp));
                    }
                }
            }

            const CmdResult pmon = ctx.runCmd(QStringLiteral("nvidia-smi"), {QStringLiteral("pmon"), QStringLiteral("-c"), QStringLiteral("1")});
            QSet<int> pids;
            const QStringList pmonLines = pmon.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
            for (int i = 2; i < pmonLines.size(); ++i) {
                const QStringList cols = pmonLines[i].simplified().split(QLatin1Char(' '));
                bool okPid = false;
                if (cols.size() >= 2) {
                    const int pid = cols[1].toInt(&okPid);
                    if (okPid && pid > 0) {
                        pids.insert(pid);
                    }
                }
            }
            if (!pids.isEmpty()) {
                QList<int> sortedPids = pids.values();
                std::sort(sortedPids.begin(), sortedPids.end());
                QStringList procList;
                procList.reserve(sortedPids.size());
                for (int pid : sortedPids) {
                    const QString comm = readTrimmedFile(QStringLiteral("/proc/%1/comm").arg(pid));
                    procList.append(QStringLiteral("%1(%2)").arg(comm.isEmpty() ? QStringLiteral("?") : comm).arg(pid));
                }
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "Active processes on NVIDIA GPU: %1").arg(procList.join(QStringLiteral(", "))));
            } else if (verboseGpu) {
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "No active processes on NVIDIA GPU"));
            }
        } else {
            const QString err = q.stdErr.trimmed().isEmpty() ? q.stdOut.trimmed() : q.stdErr.trimmed();
            ctx.crit(QCoreApplication::translate("MaintenanceEngine", "nvidia-smi failed: %1").arg(err));
        }
    }

    // Audio & portal session daemons (cached single zero-subprocess /proc scan)
    const UserProcessSnapshot &userProcs = ctx.userProcesses();
    const bool hasPipewireBin = !QStandardPaths::findExecutable(QStringLiteral("pipewire")).isEmpty();
    const bool pwRunning = userProcs.hasComm(QStringLiteral("pipewire"));
    const bool paRunning = userProcs.hasComm(QStringLiteral("pulseaudio"));
    const bool wpRunning = userProcs.hasComm(QStringLiteral("wireplumber"));
    const bool oldMediaSession = userProcs.hasComm(QStringLiteral("pipewire-media-session"))
        || std::any_of(userProcs.cmdlines.cbegin(), userProcs.cmdlines.cend(), [](const QString &c) {
               return c.contains(QStringLiteral("pipewire-media-session"));
           });

    if (pwRunning && paRunning) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Both PipeWire and standalone PulseAudio are running concurrently — this can cause audio socket/D-Bus conflicts"));
    }
    if (wpRunning && oldMediaSession) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Deprecated pipewire-media-session is running alongside wireplumber — disable the stale session manager"));
    }

    if (hasPipewireBin) {
        if (pwRunning) {
            if (verboseGpu) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Session audio process active: %1").arg(QStringLiteral("pipewire")));
            }
        } else {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Session audio process not detected: %1").arg(QStringLiteral("pipewire")));
        }
        if (wpRunning) {
            if (verboseGpu) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Session audio process active: %1").arg(QStringLiteral("wireplumber")));
            }
        } else {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Session audio process not detected: %1").arg(QStringLiteral("wireplumber")));
        }
    } else if (!QStandardPaths::findExecutable(QStringLiteral("pulseaudio")).isEmpty()) {
        if (paRunning) {
            if (verboseGpu) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Session audio process active: pulseaudio"));
            }
        } else {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Session audio process not detected: pulseaudio"));
        }
    }

    // xdg-desktop-portal-kde (exceeds 15-char Linux comm limit; match via full cmdline)
    static const QRegularExpression portalCmdRe(QStringLiteral("(^|/)xdg-desktop-portal-kde(\\s|$)"));
    const bool portalRunning = std::any_of(
        userProcs.cmdlines.cbegin(),
        userProcs.cmdlines.cend(),
        [](const QString &c) { return portalCmdRe.match(c).hasMatch(); });
    if (portalRunning) {
        if (verboseGpu) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Session process active: xdg-desktop-portal-kde"));
        }
    } else {
        const QString dbusSvc = QStringLiteral("/usr/share/dbus-1/services/org.freedesktop.impl.portal.desktop.kde.service");
        const QString portalBin = QStringLiteral("/usr/libexec/xdg-desktop-portal-kde");
        if (QFileInfo::exists(dbusSvc) && QFileInfo::exists(portalBin)) {
            const QString rawMsg = QStringLiteral("xdg-desktop-portal-kde not running yet (D-Bus on-demand activation intact)");
            if (const MaintenanceExclusion *excl =
                    ctx.db.findMatchingExclusion(ExclusionScope::Check, rawMsg)) {
                ctx.summary.excludedCheckCount++;
                ctx.summary.exclusionHits[excl->id] = ctx.summary.exclusionHits.value(excl->id, 0) + 1;
                ctx.summary.exclusionSamples.insert(excl->id, rawMsg);
                ctx.recordExcludedSample(excl->id, rawMsg);
                ctx.summary.suppressedFindings.append(
                    {ctx.currentSection, MaintenanceLevel::Info, rawMsg, rawMsg, ExclusionScope::Check, excl->id});
                ctx.log(MaintenanceLogLevel::Detail, QStringLiteral("[EXCL] %1").arg(rawMsg));
                if (ctx.opts.showExcluded) {
                    MaintenanceResultEntry e;
                    e.section = ctx.currentSection;
                    e.level = MaintenanceLevel::Excluded;
                    e.text = QCoreApplication::translate("MaintenanceEngine", "xdg-desktop-portal-kde idle (D-Bus on-demand activation intact)");
                    e.rawText = rawMsg;
                    e.exclusionScope = ExclusionScope::Check;
                    e.matchedExclusionId = excl->id;
                    if (ctx.cb.onEntry) {
                        ctx.cb.onEntry(e);
                    }
                }
                ctx.notifyProgress();
            } else {
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "xdg-desktop-portal-kde idle (D-Bus service and binary intact)"));
            }
        } else if (QFileInfo::exists(QStringLiteral("/usr/bin/plasmashell"))) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "xdg-desktop-portal-kde not running and D-Bus service/binary missing"));
        }
    }
}

void checkStorageAndMemory(RunContext &ctx)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "Storage & Memory"));

    const QString mountsText = readTrimmedFile(QStringLiteral("/proc/mounts"));
    QHash<QString, QPair<QString, QString>> mountInfo;
    for (const QString &ln : mountsText.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QStringList parts = ln.split(QLatin1Char(' '));
        if (parts.size() >= 4) {
            mountInfo.insert(parts[1], qMakePair(parts[2], parts[3]));
        }
    }

    QStringList mountsToInspect = {QStringLiteral("/")};
    if (mountInfo.contains(QStringLiteral("/boot"))) {
        mountsToInspect.append(QStringLiteral("/boot"));
    }
    if (mountInfo.contains(QStringLiteral("/boot/efi"))) {
        mountsToInspect.append(QStringLiteral("/boot/efi"));
    }
    if (mountInfo.contains(QStringLiteral("/home"))) {
        mountsToInspect.append(QStringLiteral("/home"));
    }

    for (const QString &mnt : mountsToInspect) {
        struct statvfs st {};
        if (::statvfs(mnt.toLocal8Bit().constData(), &st) != 0 || st.f_blocks == 0) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Could not inspect disk usage for %1").arg(mnt));
            continue;
        }
        const qint64 total = static_cast<qint64>(st.f_blocks) * static_cast<qint64>(st.f_frsize);
        const qint64 avail = static_cast<qint64>(st.f_bavail) * static_cast<qint64>(st.f_frsize);
        const qint64 used = qMax<qint64>(0, total - avail);
        const double pct = total > 0 ? (static_cast<double>(used) / static_cast<double>(total)) * 100.0 : 0.0;
        const QString msg = QCoreApplication::translate("MaintenanceEngine", "%1: %2 / %3 (%4% used, %5 free)")
                                .arg(mnt,
                                     MaintenanceEngine::formatBytes(used),
                                     MaintenanceEngine::formatBytes(total),
                                     QString::number(pct, 'f', 1),
                                     MaintenanceEngine::formatBytes(avail));
        if (pct >= 90.0) {
            ctx.crit(msg);
        } else if (pct >= 80.0) {
            ctx.warn(msg);
        } else {
            ctx.ok(msg);
        }

        // Critical check: detect accidental read-only remount on '/' or '/home'
        if ((mnt == QLatin1String("/") || mnt == QLatin1String("/home")) && mountInfo.contains(mnt)) {
            const QStringList optList = mountInfo.value(mnt).second.split(QLatin1Char(','));
            if (optList.contains(QStringLiteral("ro"))) {
                ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Filesystem %1 is mounted read-only (ro) — check dmesg/disk health immediately").arg(mnt));
            }
        }
    }

    // Root filesystem inspection (universal across Btrfs, ext4, XFS, F2FS, etc.)
    if (mountInfo.contains(QStringLiteral("/"))) {
        const QString fsType = mountInfo.value(QStringLiteral("/")).first;
        const QString opts = mountInfo.value(QStringLiteral("/")).second;
        if (fsType == QLatin1String("btrfs")) {
            const QStringList optList = opts.split(QLatin1Char(','));
            const bool hasCompress = std::any_of(optList.cbegin(), optList.cend(), [](const QString &o) {
                return o.startsWith(QStringLiteral("compress"));
            });
            const bool hasNoatime = optList.contains(QStringLiteral("noatime"));
            if (hasCompress && hasNoatime) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Root filesystem (btrfs) mounted with compression & noatime"));
            } else {
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "Root filesystem (btrfs) mount options: %1").arg(opts));
            }
            if (!QStandardPaths::findExecutable(QStringLiteral("btrfs")).isEmpty()) {
                if (ctx.canUseSudo()) {
                    const CmdResult st = ctx.runCmd(QStringLiteral("btrfs"), {QStringLiteral("device"), QStringLiteral("stats"), QStringLiteral("/")}, true);
                    if (st.canceled) {
                        return;
                    }
                    QStringList badStats;
                    for (const QString &ln : st.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                        const QStringList parts = ln.simplified().split(QLatin1Char(' '));
                        bool okNum = false;
                        if (parts.size() >= 2 && parts.last().toLongLong(&okNum) > 0 && okNum) {
                            badStats.append(ln.trimmed());
                        }
                    }
                    if (!badStats.isEmpty()) {
                        ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Btrfs device errors detected: %1").arg(badStats.join(QStringLiteral("; "))));
                    } else if (st.exitCode == 0) {
                        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Btrfs device stats: 0 read/write/flush/corruption errors"));
                    }
                } else {
                    ctx.info(QCoreApplication::translate("MaintenanceEngine", "Enable sudo to inspect 'btrfs device stats /'"));
                }
            }
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Root filesystem: %1 (%2)").arg(fsType, opts));
        }
    }

    if (mountInfo.contains(QStringLiteral("/boot/efi"))) {
        const QString efiOpts = mountInfo.value(QStringLiteral("/boot/efi")).second;
        if ((efiOpts.contains(QStringLiteral("fmask=0077")) && efiOpts.contains(QStringLiteral("dmask=0077")))
            || efiOpts.contains(QStringLiteral("umask=0077"))) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Secure mount permissions on /boot/efi (0077)"));
        } else {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "/boot/efi permissions are broader than 0077 (%1)").arg(efiOpts));
        }
    }

    // RAM & ZRAM / Swap
    const QString meminfo = readTrimmedFile(QStringLiteral("/proc/meminfo"));
    qint64 memTotalKb = 0, memAvailKb = 0, swapTotalKb = 0, swapFreeKb = 0;
    for (const QString &ln : meminfo.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QStringList parts = ln.simplified().split(QLatin1Char(' '));
        if (parts.size() >= 2) {
            if (parts[0] == QLatin1String("MemTotal:")) {
                memTotalKb = parts[1].toLongLong();
            } else if (parts[0] == QLatin1String("MemAvailable:")) {
                memAvailKb = parts[1].toLongLong();
            } else if (parts[0] == QLatin1String("SwapTotal:")) {
                swapTotalKb = parts[1].toLongLong();
            } else if (parts[0] == QLatin1String("SwapFree:")) {
                swapFreeKb = parts[1].toLongLong();
            }
        }
    }
    if (memTotalKb > 0) {
        const qint64 usedBytes = qMax<qint64>(0, memTotalKb - memAvailKb) * 1024;
        const qint64 totalBytes = memTotalKb * 1024;
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Memory: %1 used / %2 total (%3 available)")
                   .arg(MaintenanceEngine::formatBytes(usedBytes),
                        MaintenanceEngine::formatBytes(totalBytes),
                        MaintenanceEngine::formatBytes(memAvailKb * 1024)));
    }

    bool zramReported = false;
    if (!QStandardPaths::findExecutable(QStringLiteral("zramctl")).isEmpty()) {
        const CmdResult zr = ctx.runCmd(
            QStringLiteral("zramctl"),
            {QStringLiteral("--noheadings"), QStringLiteral("--output"), QStringLiteral("NAME,DISKSIZE,DATA,COMPR,TOTAL,ALGORITHM")});
        const QStringList zlines = zr.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        if (zr.exitCode == 0 && !zlines.isEmpty()) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "ZRAM active: %1").arg(zlines.first().simplified()));
            zramReported = true;
        }
    }
    if (!zramReported) {
        if (swapTotalKb > 0) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Swap active: %1 used / %2 total")
                       .arg(MaintenanceEngine::formatBytes((swapTotalKb - swapFreeKb) * 1024),
                            MaintenanceEngine::formatBytes(swapTotalKb * 1024)));
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "No active swap or ZRAM device detected"));
        }
    }

    // Optional NVMe / SATA SMART disk health check (when smartmontools is installed and sudo is available)
    if (ctx.canUseSudo() && !QStandardPaths::findExecutable(QStringLiteral("smartctl")).isEmpty()) {
        QDir devDir(QStringLiteral("/dev"));
        QStringList disks;
        for (const QString &nvme : devDir.entryList({QStringLiteral("nvme[0-9]n[0-9]")}, QDir::System, QDir::Name)) {
            disks.append(QStringLiteral("/dev/") + nvme);
        }
        for (const QString &sd : devDir.entryList({QStringLiteral("sd[a-z]")}, QDir::System, QDir::Name)) {
            disks.append(QStringLiteral("/dev/") + sd);
        }
        int passedSmart = 0;
        for (const QString &disk : disks) {
            if (ctx.isCanceled()) {
                return;
            }
            const CmdResult sm = ctx.runCmd(QStringLiteral("smartctl"), {QStringLiteral("-H"), disk}, true, 15000);
            if (sm.stdOut.contains(QStringLiteral("PASSED"), Qt::CaseInsensitive)
                || sm.stdOut.contains(QStringLiteral("OK"), Qt::CaseInsensitive)) {
                ++passedSmart;
            } else if (sm.stdOut.contains(QStringLiteral("FAILED"), Qt::CaseInsensitive)) {
                ctx.crit(QCoreApplication::translate("MaintenanceEngine", "SMART health check FAILED on %1 — back up data immediately").arg(disk));
            }
        }
        if (passedSmart > 0) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "SMART disk health PASSED on %1 drive(s)").arg(passedSmart));
        }
    }
}

void checkTuningAndPlasma(RunContext &ctx)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "System Tuning & KDE Plasma 6"));

    const QString watchesStr = readTrimmedFile(QStringLiteral("/proc/sys/fs/inotify/max_user_watches"));
    const QString instStr = readTrimmedFile(QStringLiteral("/proc/sys/fs/inotify/max_user_instances"));
    bool okW = false, okI = false;
    const int watches = watchesStr.toInt(&okW);
    const int instances = instStr.toInt(&okI);
    if (okW && okI) {
        if (watches < 65536 || instances < 256) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Low inotify limits (watches=%1, instances=%2) — KDE file watchers may run out of descriptors")
                         .arg(watches)
                         .arg(instances));
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "inotify limits healthy (max_user_watches=%1, max_user_instances=%2)")
                       .arg(watches)
                       .arg(instances));
        }
    }

    const QString swappiness = readTrimmedFile(QStringLiteral("/proc/sys/vm/swappiness"));
    const QString cc = readTrimmedFile(QStringLiteral("/proc/sys/net/ipv4/tcp_congestion_control"));
    if (!swappiness.isEmpty() || !cc.isEmpty()) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Kernel tuning: vm.swappiness=%1 · tcp_congestion_control=%2")
                     .arg(swappiness.isEmpty() ? QStringLiteral("?") : swappiness,
                          cc.isEmpty() ? QStringLiteral("?") : cc));
    }

    // UTF-8 locale & XDG_RUNTIME_DIR health (Void Handbook KDE/Wayland/PipeWire prerequisites)
    const QString langEnv = !qEnvironmentVariable("LC_ALL").isEmpty()
        ? qEnvironmentVariable("LC_ALL")
        : qEnvironmentVariable("LANG");
    if (!langEnv.isEmpty() && !langEnv.contains(QStringLiteral("UTF-8"), Qt::CaseInsensitive)
        && !langEnv.contains(QStringLiteral("utf8"), Qt::CaseInsensitive)) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Non-UTF-8 session locale detected (%1) — Qt6/KDE apps expect a UTF-8 locale").arg(langEnv));
    }

    const QString runtimeDir = qEnvironmentVariable("XDG_RUNTIME_DIR");
    if (runtimeDir.isEmpty()) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "XDG_RUNTIME_DIR is not set (required by Wayland, PipeWire, and KDE Plasma)"));
    } else {
        struct stat st {};
        if (::stat(runtimeDir.toLocal8Bit().constData(), &st) == 0) {
            const mode_t perms = st.st_mode & 0777;
            if (st.st_uid != ::getuid() || perms != 0700) {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "XDG_RUNTIME_DIR (%1) has unexpected ownership or permissions (mode 0%2, expected 0700)")
                             .arg(runtimeDir, QString::number(perms, 8)));
            }
        }
    }

    if (!QStandardPaths::findExecutable(QStringLiteral("flatpak")).isEmpty()) {
        const QString fpExports = QDir::homePath() + QStringLiteral("/.local/share/flatpak/exports/share/applications");
        if (QFileInfo(fpExports).isDir()) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "User Flatpak desktop export directory present for kded6"));
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "User Flatpak export directory not created yet (%1)").arg(fpExports));
        }
    }

    const UserProcessSnapshot &userProcs = ctx.userProcesses();
    const QVector<int> plasmaPids = userProcs.pidsByComm.value(QStringLiteral("plasmashell"));
    if (!plasmaPids.isEmpty()) {
        const QString pid = QString::number(plasmaPids.first());
        const QFileInfo fd1(QStringLiteral("/proc/%1/fd/1").arg(pid));
        const QString target = fd1.isSymLink() ? fd1.symLinkTarget() : QString();
        if (target.startsWith(QStringLiteral("/dev/pts/"))) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "plasmashell (%1) is attached to a terminal PTY (%2) — closing that terminal can crash apps. Use Quick Update or refresh KDE Plasma.")
                         .arg(pid, target));
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "plasmashell (%1) running and cleanly detached from terminal PTY").arg(pid));
        }

        if (userProcs.hasComm(QStringLiteral("kded6"))) {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "kded6 background daemon running"));
        } else {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "kded6 daemon not detected in current KDE Plasma session"));
        }
    } else if (!qEnvironmentVariableIsEmpty("KDE_FULL_SESSION")) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "KDE session detected but plasmashell is not running"));
    }
}

void checkXbps(RunContext &ctx)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "XBPS Integrity & Package Cache"));

    if (ctx.canUseSudo()) {
        const CmdResult res = ctx.runCmd(QStringLiteral("xbps-pkgdb"), {QStringLiteral("-a")}, true, 90000);
        if (res.canceled) {
            return;
        }
        const QStringList combined = (res.stdOut + QLatin1Char('\n') + res.stdErr)
                                         .split(QLatin1Char('\n'), Qt::SkipEmptyParts);

        QStringList realIssues;
        QStringList excludedLines;
        QStringList excludedIds;
        QSet<QString> excludedPkgs;
        QHash<QString, int> xbpsHits;
        QHash<QString, QString> xbpsSamples;
        MaintenanceEngine::classifyXbpsPkgdbOutput(
            combined, ctx.db, &realIssues, &excludedLines, &excludedPkgs, &xbpsHits, &xbpsSamples, &excludedIds);

        for (auto it = xbpsHits.constBegin(); it != xbpsHits.constEnd(); ++it) {
            ctx.summary.exclusionHits[it.key()] = ctx.summary.exclusionHits.value(it.key(), 0) + it.value();
        }
        for (auto it = xbpsSamples.constBegin(); it != xbpsSamples.constEnd(); ++it) {
            if (!ctx.summary.exclusionSamples.contains(it.key())) {
                ctx.summary.exclusionSamples.insert(it.key(), it.value());
            }
        }
        for (int i = 0; i < excludedLines.size(); ++i) {
            const QString eid = (i < excludedIds.size() && !excludedIds[i].isEmpty())
                ? excludedIds[i]
                : QStringLiteral("xbps-excluded");
            ctx.recordExcludedSample(eid, excludedLines[i]);
            ctx.summary.suppressedFindings.append(
                {ctx.currentSection, MaintenanceLevel::Crit, excludedLines[i], excludedLines[i], ExclusionScope::Xbps, eid});
        }

        if (!realIssues.isEmpty()) {
            ctx.crit(QCoreApplication::translate("MaintenanceEngine", "xbps-pkgdb -a reported %1 issue(s):").arg(realIssues.size()));
            const int cap = qMin(realIssues.size(), 25);
            for (int i = 0; i < cap; ++i) {
                ctx.detail(realIssues[i], realIssues[i], ExclusionScope::Xbps, true);
            }
            if (realIssues.size() > cap) {
                ctx.detail(QCoreApplication::translate("MaintenanceEngine", "... and %1 more issue(s)").arg(realIssues.size() - cap),
                           QString(),
                           ExclusionScope::Xbps,
                           false);
            }
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "XBPS package database integrity clean"));
        }

        if (!excludedLines.isEmpty()) {
            const int suppressedCount = excludedPkgs.isEmpty() ? excludedLines.size() : excludedPkgs.size();
            ctx.summary.excludedXbpsCount += suppressedCount;
            const QString exclSummary = QCoreApplication::translate(
                                            "MaintenanceEngine",
                                            "Excluded %1 known xbps-pkgdb item(s) via local database (%2 line(s))")
                                            .arg(suppressedCount)
                                            .arg(excludedLines.size());
            ctx.log(MaintenanceLogLevel::Detail, QStringLiteral("[EXCL] ") + exclSummary);
            if (ctx.opts.showExcluded) {
                const bool es = QCoreApplication::instance()
                    && QCoreApplication::instance()->property("uiLanguage").toString() == QLatin1String("es_ES");
                QStringList ruleOrder;
                QHash<QString, QStringList> linesByRule;
                for (int i = 0; i < excludedLines.size(); ++i) {
                    const QString eid = (i < excludedIds.size() && !excludedIds[i].isEmpty())
                        ? excludedIds[i]
                        : QStringLiteral("xbps-excluded");
                    if (!linesByRule.contains(eid)) {
                        ruleOrder.append(eid);
                    }
                    linesByRule[eid].append(excludedLines[i]);
                }
                for (const QString &eid : ruleOrder) {
                    const QStringList &ruleLines = linesByRule.value(eid);
                    const MaintenanceExclusion *rule = ctx.db.findById(eid);
                    const QString ruleLbl = rule ? rule->displayLabel(es) : exclSummary;
                    if (ctx.cb.onEntry) {
                        MaintenanceResultEntry e;
                        e.section = ctx.currentSection;
                        e.level = MaintenanceLevel::Excluded;
                        e.text = QCoreApplication::translate("MaintenanceEngine", "%1 (%2 excluded):")
                                     .arg(ruleLbl)
                                     .arg(ruleLines.size());
                        e.rawText = ruleLbl;
                        e.exclusionScope = ExclusionScope::Xbps;
                        e.matchedExclusionId = eid;
                        e.excludable = false;
                        ctx.cb.onEntry(e);
                    }
                    for (const QString &ign : ruleLines) {
                        ctx.detail(ign, ign, ExclusionScope::Xbps, false, eid);
                    }
                }
            }
            ctx.notifyProgress();
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "No-sudo mode: skipping 'xbps-pkgdb -a' integrity audit"));
    }

    const CmdResult orphRes = ctx.runCmd(QStringLiteral("xbps-query"), {QStringLiteral("-O")});
    if (orphRes.canceled) {
        return;
    }
    QStringList orphans;
    for (const QString &ln : orphRes.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QString t = ln.trimmed();
        if (!t.isEmpty()) {
            orphans.append(t);
        }
    }
    if (!orphans.isEmpty()) {
        QStringList preview = orphans.mid(0, 8);
        QString suffix = (orphans.size() > 8) ? QStringLiteral("…") : QString();
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "%1 XBPS orphan package(s): %2%3")
                     .arg(orphans.size())
                     .arg(preview.join(QStringLiteral(", ")), suffix));
    } else {
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "No XBPS orphan packages"));
    }

    // Void Handbook check: unconfigured / broken-state packages (non-'ii' in xbps-query -l)
    const CmdResult &listRes = ctx.xbpsQueryList();
    if (!listRes.canceled && listRes.exitCode == 0) {
        const QStringList unconfigured = MaintenanceEngine::parseUnconfiguredXbpsPackages(listRes.stdOut);
        if (!unconfigured.isEmpty()) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "%1 unconfigured/incomplete XBPS package(s): %2 (run 'sudo xbps-reconfigure -a' or Clean mode)")
                         .arg(unconfigured.size())
                         .arg(unconfigured.mid(0, 8).join(QStringLiteral(", "))));
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "All installed XBPS packages properly configured (state ii)"));
        }
    }

    // Void Handbook check: held packages (xbps-query -H)
    const CmdResult holdRes = ctx.runCmd(QStringLiteral("xbps-query"), {QStringLiteral("-H")});
    if (!holdRes.canceled && holdRes.exitCode == 0) {
        QStringList held;
        for (const QString &ln : holdRes.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString t = ln.trimmed();
            if (!t.isEmpty()) {
                held.append(t);
            }
        }
        if (!held.isEmpty()) {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "%1 XBPS package(s) on hold: %2")
                         .arg(held.size())
                         .arg(held.mid(0, 10).join(QStringLiteral(", "))));
        }
    }

    // Void Handbook check: pending /etc/*.new-* XBPS config merge files
    const CmdResult newCfgRes = ctx.runCmd(
        QStringLiteral("find"),
        {QStringLiteral("/etc"), QStringLiteral("-maxdepth"), QStringLiteral("4"),
         QStringLiteral("-type"), QStringLiteral("f"), QStringLiteral("-name"), QStringLiteral("*.new-*")},
        false,
        15000);
    if (!newCfgRes.canceled) {
        QStringList newCfgs;
        for (const QString &ln : newCfgRes.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString t = ln.trimmed();
            if (!t.isEmpty()) {
                newCfgs.append(t);
            }
        }
        if (!newCfgs.isEmpty()) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "%1 pending XBPS *.new-* config file(s) in /etc need review/merge:")
                         .arg(newCfgs.size()));
            for (const QString &p : newCfgs.mid(0, 15)) {
                ctx.detail(p, p, ExclusionScope::Xbps, true);
            }
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "No pending *.new-* XBPS config merges in /etc"));
        }
    }

    // Void community (xtools) check: running processes holding deleted/upgraded libraries
    if (!QStandardPaths::findExecutable(QStringLiteral("xcheckrestart")).isEmpty()) {
        if (ctx.canUseSudo()) {
            const CmdResult xcr = ctx.runCmd(QStringLiteral("xcheckrestart"), {}, true, 30000);
            if (!xcr.canceled && xcr.exitCode == 0) {
                QStringList stale;
                for (const QString &ln : xcr.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                    const QString t = ln.trimmed();
                    if (!t.isEmpty()) {
                        stale.append(t);
                    }
                }
                if (!stale.isEmpty()) {
                    ctx.warn(QCoreApplication::translate("MaintenanceEngine", "xcheckrestart: %1 running process(es) still using outdated libraries (restart services or reboot):")
                                 .arg(stale.size()));
                    for (const QString &s : stale.mid(0, 15)) {
                        ctx.detail(s, s, ExclusionScope::Check, true);
                    }
                } else {
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "xcheckrestart: no running processes using outdated libraries"));
                }
            }
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "No-sudo mode: skipping 'xcheckrestart' stale-library check"));
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Optional tip: install 'xtools' to enable 'xcheckrestart' stale-library detection"));
    }

    const QString cacheXbps = QStringLiteral("/var/cache/xbps");
    if (QFileInfo(cacheXbps).isDir()) {
        const qint64 sz = MaintenanceEngine::directorySize(cacheXbps);
        const QString msg = QCoreApplication::translate("MaintenanceEngine", "XBPS cache (/var/cache/xbps): %1").arg(MaintenanceEngine::formatBytes(sz));
        if (sz > 1500LL * 1024LL * 1024LL) {
            ctx.warn(msg + QCoreApplication::translate("MaintenanceEngine", " (consider running Clean mode)"));
        } else {
            ctx.info(msg);
        }
    }
}

void checkFlatpak(RunContext &ctx)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "Flatpak Health & Overrides"));

    if (QStandardPaths::findExecutable(QStringLiteral("flatpak")).isEmpty()) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Flatpak not installed"));
        return;
    }

    const QDir ovDir(QDir::homePath() + QStringLiteral("/.local/share/flatpak/overrides"));
    int dangerousOverrides = 0;
    if (ovDir.exists()) {
        for (const QString &fileName : ovDir.entryList(QDir::Files, QDir::Name)) {
            const QString txt = readTrimmedFile(ovDir.filePath(fileName));
            if (txt.contains(QStringLiteral("unset-environment=XDG_SESSION_TYPE"))) {
                ++dangerousOverrides;
                ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Flatpak override '%1' sets 'unset-environment=XDG_SESSION_TYPE' (breaks native Wayland; reset with 'flatpak override --user --reset %1')")
                             .arg(fileName));
            }
        }
    }
    if (dangerousOverrides == 0) {
        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "No conflicting Wayland/XDG_SESSION_TYPE Flatpak overrides detected"));
    }

    static const QRegularExpression numRowRe(QStringLiteral("^\\s*\\d+\\.\\s+\\S+"));
    for (const QString &scope : {QStringLiteral("--system"), QStringLiteral("--user")}) {
        const CmdResult unused = ctx.runCmd(
            QStringLiteral("flatpak"),
            {QStringLiteral("uninstall"), scope, QStringLiteral("--unused"), QStringLiteral("--assumeno")});
        if (unused.canceled) {
            return;
        }
        int count = 0;
        for (const QString &ln : unused.stdOut.split(QLatin1Char('\n'))) {
            if (numRowRe.match(ln).hasMatch()) {
                ++count;
            }
        }
        const QString scopeName = scope.mid(2);
        if (count > 0) {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Flatpak (%1): %2 unused runtime(s)/extension(s) pending cleanup")
                         .arg(scopeName)
                         .arg(count));
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Flatpak (%1): no unused runtimes").arg(scopeName));
        }
    }
}

void checkLogs(RunContext &ctx, int maxItems, bool includeDmesg = true)
{
    ctx.section(includeDmesg
                    ? QCoreApplication::translate("MaintenanceEngine", "Smart Log Analysis (dmesg + socklog)")
                    : QCoreApplication::translate("MaintenanceEngine", "Post-Rotation Log Check (socklog)"));

    QHash<QString, QPair<QString, int>> realErrs;
    QStringList realErrOrder;
    QHash<QString, QPair<QString, int>> realWarns;
    QStringList realWarnOrder;
    int suppressedTotal = 0;
    QHash<QString, int> hitsById;
    QHash<QString, QString> samplesById;
    QVector<MaintenanceEngine::ExcludedLogItem> excludedItems;

    int sourcesRead = 0;
    bool dmesgUsedSudo = false;

    if (includeDmesg) {
        CmdResult dmesgErr = ctx.canUseSudo()
            ? ctx.runCmd(QStringLiteral("dmesg"), {QStringLiteral("--level=emerg,alert,crit,err"), QStringLiteral("--color=never")}, true)
            : CmdResult();
        if (dmesgErr.canceled) {
            return;
        }
        if (ctx.canUseSudo() && dmesgErr.exitCode == 0) {
            dmesgUsedSudo = true;
            sourcesRead++;
            MaintenanceEngine::analyzeLogBatch(
                QStringLiteral("dmesg"),
                dmesgErr.stdOut.split(QLatin1Char('\n')),
                QStringLiteral("err"),
                ctx.db,
                realErrs,
                realErrOrder,
                realWarns,
                realWarnOrder,
                suppressedTotal,
                hitsById,
                samplesById,
                &excludedItems);
        } else {
            const CmdResult dmesgPlain = ctx.runCmd(
                QStringLiteral("dmesg"),
                {QStringLiteral("--level=emerg,alert,crit,err"), QStringLiteral("--color=never")},
                false);
            if (dmesgPlain.canceled) {
                return;
            }
            if (dmesgPlain.exitCode == 0) {
                sourcesRead++;
                MaintenanceEngine::analyzeLogBatch(
                    QStringLiteral("dmesg"),
                    dmesgPlain.stdOut.split(QLatin1Char('\n')),
                    QStringLiteral("err"),
                    ctx.db,
                    realErrs,
                    realErrOrder,
                    realWarns,
                    realWarnOrder,
                    suppressedTotal,
                    hitsById,
                    samplesById,
                    &excludedItems);
            } else {
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "Could not read dmesg (requires sudo)"));
            }
        }

        const CmdResult dmesgWarn = ctx.runCmd(
            QStringLiteral("dmesg"),
            {QStringLiteral("--level=warn"), QStringLiteral("--color=never")},
            dmesgUsedSudo);
        if (dmesgWarn.canceled) {
            return;
        }
        if (dmesgWarn.exitCode == 0) {
            MaintenanceEngine::analyzeLogBatch(
                QStringLiteral("dmesg"),
                dmesgWarn.stdOut.split(QLatin1Char('\n')),
                QStringLiteral("warn"),
                ctx.db,
                realErrs,
                realErrOrder,
                realWarns,
                realWarnOrder,
                suppressedTotal,
                hitsById,
                samplesById,
                &excludedItems);
        }
    }

    struct SocklogTarget {
        const char *source;
        const char *path;
        const char *forceLevel;
    };
    const SocklogTarget socklogs[] = {
        {"socklog/errors", "/var/log/socklog/errors/current", "err"},
        {"socklog/kernel", "/var/log/socklog/kernel/current", ""},
        {"socklog/daemon", "/var/log/socklog/daemon/current", ""},
        {"socklog/user", "/var/log/socklog/user/current", ""},
    };
    if (ctx.canUseSudo()) {
        for (const SocklogTarget &t : socklogs) {
            if (ctx.isCanceled()) {
                return;
            }
            const CmdResult tail = ctx.runCmd(
                QStringLiteral("tail"),
                {QStringLiteral("-n"), QStringLiteral("250"), QString::fromLatin1(t.path)},
                true);
            if (tail.canceled) {
                return;
            }
            if (tail.exitCode == 0) {
                sourcesRead++;
                QStringList filtered;
                const QString forceLvl = QString::fromLatin1(t.forceLevel);
                for (const QString &ln : tail.stdOut.split(QLatin1Char('\n'))) {
                    if (forceLvl.isEmpty()
                        && (ln.contains(QStringLiteral(".info:"))
                            || ln.contains(QStringLiteral(".notice:"))
                            || ln.contains(QStringLiteral(".debug:")))) {
                        if (!MaintenanceEngine::isErrorLogLine(ln)) {
                            continue;
                        }
                    }
                    filtered.append(ln);
                }
                MaintenanceEngine::analyzeLogBatch(
                    QString::fromLatin1(t.source),
                    filtered,
                    forceLvl,
                    ctx.db,
                    realErrs,
                    realErrOrder,
                    realWarns,
                    realWarnOrder,
                    suppressedTotal,
                    hitsById,
                    samplesById,
                    &excludedItems);
            }
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "No-sudo mode: skipping /var/log/socklog/*/current"));
    }

    ctx.summary.excludedLogCount += suppressedTotal;
    for (auto it = hitsById.constBegin(); it != hitsById.constEnd(); ++it) {
        ctx.summary.exclusionHits[it.key()] = ctx.summary.exclusionHits.value(it.key(), 0) + it.value();
    }
    for (auto it = samplesById.constBegin(); it != samplesById.constEnd(); ++it) {
        if (!ctx.summary.exclusionSamples.contains(it.key())) {
            ctx.summary.exclusionSamples.insert(it.key(), it.value());
        }
    }
    for (const auto &item : excludedItems) {
        const QString mult = item.count > 1 ? QStringLiteral(" (x%1)").arg(item.count) : QString();
        const QString disp = QStringLiteral("[%1]%2 %3").arg(item.source, mult, item.normLine);
        ctx.recordExcludedSample(item.exclusionId, disp);
        ctx.summary.suppressedFindings.append(
            {ctx.currentSection, item.originalLevel, disp, item.normLine, ExclusionScope::Log, item.exclusionId});
    }

    if (sourcesRead == 0) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "No log sources could be read (enable sudo to analyze dmesg and socklog)"));
        return;
    }

    if (!realErrOrder.isEmpty()) {
        ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Found %1 distinct error type(s) in logs:").arg(realErrOrder.size()));
        const int cap = qMin(realErrOrder.size(), maxItems);
        for (int i = 0; i < cap; ++i) {
            const QString &msg = realErrOrder[i];
            const auto pair = realErrs.value(msg);
            const QString mult = pair.second > 1 ? QStringLiteral(" (x%1)").arg(pair.second) : QString();
            const QString display = QStringLiteral("[%1]%2 %3").arg(pair.first, mult, msg);
            ctx.detail(display, msg, ExclusionScope::Log, true);
        }
        if (realErrOrder.size() > maxItems) {
            ctx.detail(QCoreApplication::translate("MaintenanceEngine", "... and %1 more (run System logs mode to view up to 50)").arg(realErrOrder.size() - maxItems),
                       QString(),
                       ExclusionScope::Log,
                       false);
        }
    } else {
        ctx.ok(includeDmesg
                   ? QCoreApplication::translate("MaintenanceEngine", "No real critical errors found in dmesg or socklog")
                   : QCoreApplication::translate("MaintenanceEngine", "No real critical errors found in rotated socklog files"));
    }

    if (!realWarnOrder.isEmpty()) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Found %1 distinct warning type(s) in logs:").arg(realWarnOrder.size()));
        const int cap = qMin(realWarnOrder.size(), maxItems);
        for (int i = 0; i < cap; ++i) {
            const QString &msg = realWarnOrder[i];
            const auto pair = realWarns.value(msg);
            const QString mult = pair.second > 1 ? QStringLiteral(" (x%1)").arg(pair.second) : QString();
            const QString display = QStringLiteral("[%1]%2 %3").arg(pair.first, mult, msg);
            ctx.detail(display, msg, ExclusionScope::Log, true);
        }
        if (realWarnOrder.size() > maxItems) {
            ctx.detail(QCoreApplication::translate("MaintenanceEngine", "... and %1 more (run System logs mode to view up to 50)").arg(realWarnOrder.size() - maxItems),
                       QString(),
                       ExclusionScope::Log,
                       false);
        }
    } else {
        ctx.ok(includeDmesg
                   ? QCoreApplication::translate("MaintenanceEngine", "No relevant warnings found in logs")
                   : QCoreApplication::translate("MaintenanceEngine", "No relevant warnings found in rotated socklog files"));
    }

    if (suppressedTotal > 0) {
        const QString summaryLine = QCoreApplication::translate(
                                        "MaintenanceEngine",
                                        "Excluded %1 known log line(s) across %2 active exclusion rule(s)")
                                        .arg(suppressedTotal)
                                        .arg(hitsById.size());
        ctx.log(MaintenanceLogLevel::Info, summaryLine);
        if (ctx.opts.showExcluded) {
            std::sort(excludedItems.begin(), excludedItems.end(), [](const auto &a, const auto &b) {
                return a.count > b.count;
            });
            const bool es = QCoreApplication::instance()
                && QCoreApplication::instance()->property("uiLanguage").toString() == QLatin1String("es_ES");

            // Group suppressed items by exclusion rule so every rule renders as one
            // clean collapsible [EXCL] result containing all of its matched log lines.
            QHash<QString, QVector<MaintenanceEngine::ExcludedLogItem>> groupedByRule;
            QHash<QString, int> totalHitsPerRule;
            QStringList ruleOrder;
            for (const auto &item : excludedItems) {
                if (!groupedByRule.contains(item.exclusionId)) {
                    ruleOrder.append(item.exclusionId);
                }
                groupedByRule[item.exclusionId].append(item);
                totalHitsPerRule[item.exclusionId] = totalHitsPerRule.value(item.exclusionId, 0) + item.count;
            }
            std::sort(ruleOrder.begin(), ruleOrder.end(), [&](const QString &a, const QString &b) {
                return totalHitsPerRule.value(a) > totalHitsPerRule.value(b);
            });

            for (const QString &ruleId : ruleOrder) {
                const auto &ruleItems = groupedByRule.value(ruleId);
                const MaintenanceExclusion *rule = ctx.db.findById(ruleId);
                const QString ruleLbl = rule ? rule->displayLabel(es) : ruleId;
                const int ruleHits = totalHitsPerRule.value(ruleId, ruleItems.size());

                if (ctx.cb.onEntry) {
                    MaintenanceResultEntry e;
                    e.section = ctx.currentSection;
                    e.level = MaintenanceLevel::Excluded;
                    e.text = (ruleItems.size() > 1)
                        ? QCoreApplication::translate("MaintenanceEngine", "%1 (%2 excluded · %3 distinct):")
                              .arg(ruleLbl)
                              .arg(ruleHits)
                              .arg(ruleItems.size())
                        : QCoreApplication::translate("MaintenanceEngine", "%1 (%2 excluded):")
                              .arg(ruleLbl)
                              .arg(ruleHits);
                    e.rawText = ruleLbl;
                    e.exclusionScope = ExclusionScope::Log;
                    e.matchedExclusionId = ruleId;
                    e.excludable = false;
                    ctx.cb.onEntry(e);
                }

                const int cap = qMin(ruleItems.size(), maxItems);
                for (int i = 0; i < cap; ++i) {
                    const auto &item = ruleItems[i];
                    const QString mult = item.count > 1 ? QStringLiteral(" (x%1)").arg(item.count) : QString();
                    const QString display = QStringLiteral("[%1]%2 %3").arg(item.source, mult, item.normLine);
                    ctx.detail(display, item.normLine, ExclusionScope::Log, false, item.exclusionId);
                }
                if (ruleItems.size() > cap) {
                    ctx.detail(QCoreApplication::translate("MaintenanceEngine", "... and %1 more excluded log pattern(s)")
                                   .arg(ruleItems.size() - cap),
                               QString(),
                               ExclusionScope::Log,
                               false,
                               ruleId);
                }
            }
        }
        ctx.notifyProgress();
    }
}

// ---------------------------------------------------------------------------
// Safe & Deep Cleanup
// ---------------------------------------------------------------------------

struct CleanupChanges {
    bool kernelsPurged = false;
    bool xbpsReconfigured = false;
    bool xbpsOrphansRemoved = false;
    bool socklogRotated = false;
    bool flatpakRemoved = false;
    bool storageChanged = false;
};

bool rotateActiveSocklog(RunContext &ctx)
{
    const QString socklogLogSvc = QStringLiteral("/var/service/socklog-unix/log");
    if (!QFileInfo::exists(socklogLogSvc)) {
        ctx.info(QCoreApplication::translate(
            "MaintenanceEngine",
            "socklog-unix log service is not enabled in /var/service — skipping active socklog rotation"));
        return false;
    }
    if (QStandardPaths::findExecutable(QStringLiteral("sv")).isEmpty()) {
        ctx.warn(QCoreApplication::translate(
            "MaintenanceEngine",
            "sv command not found — skipping active socklog rotation"));
        return false;
    }
    if (!ctx.canUseSudo()) {
        ctx.info(QCoreApplication::translate(
            "MaintenanceEngine",
            "No-sudo mode: skipping active socklog rotation (requires sudo)"));
        return false;
    }
    if (!ctx.confirm(QCoreApplication::translate(
                         "MaintenanceEngine",
                         "Rotate active socklog logs ('current' → archived) via sudo sv alarm /var/service/socklog-unix/log?"),
                     true)) {
        return false;
    }
    if (ctx.opts.dryRun) {
        ctx.info(QCoreApplication::translate(
            "MaintenanceEngine",
            "[dry-run] Would rotate active socklog logs: sudo sv alarm /var/service/socklog-unix/log"));
        return false;
    }
    const CmdResult rotRes = ctx.runCmd(QStringLiteral("sv"), {QStringLiteral("alarm"), socklogLogSvc}, true, 15000);
    if (rotRes.canceled) {
        return false;
    }
    if (rotRes.exitCode == 0) {
        QThread::msleep(250);
        ctx.ok(QCoreApplication::translate(
            "MaintenanceEngine",
            "Active socklog logs rotated cleanly (fresh 'current' files started)"));
        return true;
    } else {
        const QString err = rotRes.stdErr.trimmed().isEmpty() ? rotRes.stdOut.trimmed() : rotRes.stdErr.trimmed();
        ctx.warn(QCoreApplication::translate(
                     "MaintenanceEngine",
                     "Failed to rotate active socklog logs: %1")
                     .arg(err.isEmpty() ? QString::number(rotRes.exitCode) : err));
        return false;
    }
}

CleanupChanges runCleanup(RunContext &ctx)
{
    CleanupChanges changes;
    const bool deep = ctx.opts.deep;
    const QString modeLbl = deep ? QCoreApplication::translate("MaintenanceEngine", "DEEP SAFE") : QCoreApplication::translate("MaintenanceEngine", "STANDARD SAFE");
    const QString dryLbl = ctx.opts.dryRun ? QStringLiteral(" [DRY-RUN]") : QString();
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "Cleanup: %1%2").arg(modeLbl, dryLbl));

    ctx.summary.hasFreed = true;
    ctx.summary.dryRunFreed = ctx.opts.dryRun;

    bool kdeCachesTouched = false;
    const QString verb = ctx.opts.dryRun ? QCoreApplication::translate("MaintenanceEngine", "would free") : QCoreApplication::translate("MaintenanceEngine", "freed");

    // 1. Privileged system cleanup (XBPS, orphans, vkpurge, rotated socklog)
    if (ctx.canUseSudo()) {
        const QString xbpsCache = QStringLiteral("/var/cache/xbps");
        const qint64 beforeXbps = MaintenanceEngine::directorySize(xbpsCache);
        const QString flag = deep ? QStringLiteral("-OO") : QStringLiteral("-O");
        const QString desc = deep
            ? QCoreApplication::translate("MaintenanceEngine", "outdated & uninstalled XBPS cache packages (-OO)")
            : QCoreApplication::translate("MaintenanceEngine", "outdated XBPS cache packages (-O)");
        if (beforeXbps > 0) {
            if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Clean %1 (current size: %2)?")
                                .arg(desc, MaintenanceEngine::formatBytes(beforeXbps)),
                            true)) {
                if (ctx.opts.dryRun) {
                    ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would run: sudo xbps-remove %1y").arg(flag));
                } else {
                    const CmdResult res = ctx.runCmd(QStringLiteral("xbps-remove"), {flag + QStringLiteral("y")}, true, 120000);
                    if (res.canceled) {
                        return changes;
                    }
                    const qint64 afterXbps = MaintenanceEngine::directorySize(xbpsCache);
                    const qint64 freed = qMax<qint64>(0, beforeXbps - afterXbps);
                    ctx.summary.freedBytes += freed;
                    if (freed > 0) {
                        changes.storageChanged = true;
                    }
                    if (res.exitCode == 0) {
                        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "XBPS cache cleaned (%1): freed %2").arg(flag, MaintenanceEngine::formatBytes(freed)));
                    } else {
                        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "xbps-remove %1 finished with warning: %2").arg(flag, res.stdErr.trimmed()));
                    }
                }
            }
            if (deep && !ctx.isCanceled()) {
                const qint64 remXbps = MaintenanceEngine::directorySize(xbpsCache);
                if (remXbps > 500LL * 1024LL * 1024LL) {
                    if (ctx.confirm(
                            QCoreApplication::translate("MaintenanceEngine", "%1 of installed packages remain in /var/cache/xbps. Clear *.xbps/*.sig archives (keeping *-repodata)?")
                                .arg(MaintenanceEngine::formatBytes(remXbps)),
                            false)) {
                        if (ctx.opts.dryRun) {
                            ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would remove /var/cache/xbps/*.xbps* (preserving *-repodata)"));
                        } else {
                            const CmdResult res = ctx.runCmd(
                                QStringLiteral("find"),
                                {xbpsCache, QStringLiteral("-maxdepth"), QStringLiteral("1"),
                                 QStringLiteral("-type"), QStringLiteral("f"),
                                 QStringLiteral("("), QStringLiteral("-name"), QStringLiteral("*.xbps"),
                                 QStringLiteral("-o"), QStringLiteral("-name"), QStringLiteral("*.xbps.sig*"),
                                 QStringLiteral(")"), QStringLiteral("-delete")},
                                true,
                                60000);
                            if (res.canceled) {
                                return changes;
                            }
                            const qint64 afterAll = MaintenanceEngine::directorySize(xbpsCache);
                            const qint64 freed2 = qMax<qint64>(0, remXbps - afterAll);
                            ctx.summary.freedBytes += freed2;
                            if (freed2 > 0) {
                                changes.storageChanged = true;
                            }
                            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Cached .xbps archives purged (repodata kept): freed %1")
                                       .arg(MaintenanceEngine::formatBytes(freed2)));
                        }
                    }
                }
            }
        }

        if (ctx.isCanceled()) {
            return changes;
        }

        // 1b. Pending unconfigured XBPS packages (xbps-reconfigure -a)
        const CmdResult &listRes = ctx.xbpsQueryList();
        if (!listRes.canceled && listRes.exitCode == 0) {
            const QStringList unconf = MaintenanceEngine::parseUnconfiguredXbpsPackages(listRes.stdOut);
            if (!unconf.isEmpty()) {
                if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Reconfigure %1 pending XBPS package(s) via 'xbps-reconfigure -a'?\nDetected: %2")
                                    .arg(unconf.size())
                                    .arg(unconf.mid(0, 10).join(QStringLiteral(", "))),
                                true)) {
                    if (ctx.opts.dryRun) {
                        ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would run: sudo xbps-reconfigure -a"));
                    } else {
                        const CmdResult rec = ctx.runCmd(QStringLiteral("xbps-reconfigure"), {QStringLiteral("-a")}, true, 180000);
                        ctx.invalidateXbpsListCache();
                        if (rec.canceled) {
                            return changes;
                        }
                        if (rec.exitCode == 0) {
                            changes.xbpsReconfigured = true;
                            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Reconfigured %1 pending XBPS package(s)").arg(unconf.size()));
                        } else {
                            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "xbps-reconfigure -a finished with warning: %1").arg(rec.stdErr.trimmed()));
                        }
                    }
                }
            }
        }

        if (ctx.isCanceled()) {
            return changes;
        }

        // 1c. XBPS orphans
        const CmdResult orphProbe = ctx.runCmd(QStringLiteral("xbps-query"), {QStringLiteral("-O")});
        QStringList orphans;
        for (const QString &ln : orphProbe.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString t = ln.trimmed();
            if (!t.isEmpty()) {
                orphans.append(t);
            }
        }
        if (!orphans.isEmpty()) {
            const QString preview = orphans.mid(0, 12).join(QStringLiteral(", "))
                + (orphans.size() > 12 ? QStringLiteral("…") : QString());
            if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Remove %1 XBPS orphan package(s) via 'xbps-remove -o'?\nDetected: %2")
                                .arg(orphans.size())
                                .arg(preview),
                            true)) {
                if (ctx.opts.dryRun) {
                    ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would run: sudo xbps-remove -oy"));
                } else {
                    const CmdResult res = ctx.runCmd(QStringLiteral("xbps-remove"), {QStringLiteral("-oy")}, true, 120000);
                    ctx.invalidateXbpsListCache();
                    if (res.canceled) {
                        return changes;
                    }
                    if (res.exitCode == 0) {
                        changes.xbpsOrphansRemoved = true;
                        changes.storageChanged = true;
                        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Removed %1 XBPS orphan package(s)").arg(orphans.size()));
                    } else {
                        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Failed to remove orphans: %1").arg(res.stdErr.trimmed()));
                    }
                }
            }
        } else {
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "XBPS: no orphan packages to remove"));
        }

        if (ctx.isCanceled()) {
            return changes;
        }

        // 1c. Old kernels (vkpurge)
        if (!QStandardPaths::findExecutable(QStringLiteral("vkpurge")).isEmpty()) {
            const CmdResult vk = ctx.runCmd(QStringLiteral("vkpurge"), {QStringLiteral("list")});
            QStringList oldK;
            for (const QString &ln : vk.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                const QString t = ln.trimmed();
                if (!t.isEmpty()) {
                    oldK.append(t);
                }
            }
            if (!oldK.isEmpty()) {
                if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Purge old kernel(s) (%1) with 'vkpurge rm all'?")
                                    .arg(oldK.join(QStringLiteral(", "))),
                                true)) {
                    if (ctx.opts.dryRun) {
                        ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would run: sudo vkpurge rm all (%1)")
                                     .arg(oldK.join(QStringLiteral(", "))));
                    } else {
                        const CmdResult res = ctx.runCmd(QStringLiteral("vkpurge"), {QStringLiteral("rm"), QStringLiteral("all")}, true, 120000);
                        ctx.invalidateXbpsListCache();
                        if (res.canceled) {
                            return changes;
                        }
                        if (res.exitCode == 0) {
                            changes.kernelsPurged = true;
                            changes.storageChanged = true;
                            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Purged old kernel(s): %1").arg(oldK.join(QStringLiteral(", "))));
                        } else {
                            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "vkpurge failed: %1").arg(res.stdErr.trimmed()));
                        }
                    }
                }
            } else {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "vkpurge: no old kernels to purge"));
            }
        }

        if (ctx.isCanceled()) {
            return changes;
        }

        // 1d. Deep clean: rotate active socklog ('current' -> archived) + clean rotated archives older than 14 days
        if (ctx.opts.deep) {
            if (rotateActiveSocklog(ctx)) {
                changes.socklogRotated = true;
            }
            if (ctx.isCanceled()) {
                return changes;
            }
        }

        const QString socklogRoot = QStringLiteral("/var/log/socklog");
        if (QFileInfo(socklogRoot).isDir()) {
            const CmdResult oldRot = ctx.runCmd(
                QStringLiteral("find"),
                {socklogRoot, QStringLiteral("-type"), QStringLiteral("f"),
                 QStringLiteral("-name"), QStringLiteral("@*"),
                 QStringLiteral("-mtime"), QStringLiteral("+14")},
                true);
            QStringList rotFiles;
            for (const QString &ln : oldRot.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                const QString t = ln.trimmed();
                if (!t.isEmpty()) {
                    rotFiles.append(t);
                }
            }
            if (!rotFiles.isEmpty()) {
                if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Remove %1 rotated socklog archive(s) older than 14 days ('current' untouched)?")
                                    .arg(rotFiles.size()),
                                true)) {
                    if (ctx.opts.dryRun) {
                        ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would remove %1 rotated log archive(s) in /var/log/socklog")
                                     .arg(rotFiles.size()));
                    } else {
                        ctx.runCmd(
                            QStringLiteral("find"),
                            {socklogRoot, QStringLiteral("-type"), QStringLiteral("f"),
                             QStringLiteral("-name"), QStringLiteral("@*"),
                             QStringLiteral("-mtime"), QStringLiteral("+14"), QStringLiteral("-delete")},
                            true);
                        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Cleaned %1 rotated socklog archive(s)").arg(rotFiles.size()));
                    }
                }
            }
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "No-sudo mode: skipping XBPS, vkpurge, and socklog cleanup"));
    }

    if (ctx.isCanceled()) {
        return changes;
    }

    // 2. Flatpak unused runtimes & safe caches
    const QString home = QDir::homePath();
    if (!QStandardPaths::findExecutable(QStringLiteral("flatpak")).isEmpty()) {
        static const QRegularExpression numRowRe(QStringLiteral("^\\s*\\d+\\.\\s+\\S+"));
        const QList<QPair<QString, bool>> scopes = {
            {QStringLiteral("--system"), true},
            {QStringLiteral("--user"), false},
        };
        for (const auto &sc : scopes) {
            if (ctx.isCanceled()) {
                return changes;
            }
            if (sc.second && !ctx.canUseSudo()) {
                continue;
            }
            const CmdResult probe = ctx.runCmd(
                QStringLiteral("flatpak"),
                {QStringLiteral("uninstall"), sc.first, QStringLiteral("--unused"), QStringLiteral("--assumeno")});
            int itemCount = 0;
            for (const QString &ln : probe.stdOut.split(QLatin1Char('\n'))) {
                if (numRowRe.match(ln).hasMatch()) {
                    ++itemCount;
                }
            }
            const QString scopeName = sc.first.mid(2);
            if (itemCount > 0) {
                if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Remove %1 unused Flatpak runtime(s) (%2)?").arg(itemCount).arg(scopeName), true)) {
                    if (ctx.opts.dryRun) {
                        ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would run: flatpak uninstall %1 --unused -y").arg(sc.first));
                    } else {
                        const CmdResult res = ctx.runCmd(
                            QStringLiteral("flatpak"),
                            {QStringLiteral("uninstall"), sc.first, QStringLiteral("--unused"), QStringLiteral("-y")},
                            sc.second,
                            180000);
                        if (res.canceled) {
                            return changes;
                        }
                        if (res.exitCode == 0) {
                            changes.flatpakRemoved = true;
                            changes.storageChanged = true;
                            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Flatpak (%1): removed %2 unused runtime(s)").arg(scopeName).arg(itemCount));
                        } else {
                            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Flatpak uninstall %1: %2").arg(sc.first, res.stdErr.trimmed()));
                        }
                    }
                }
            } else {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Flatpak (%1): no unused runtimes").arg(scopeName));
            }
        }

        const QString fpCache = home + QStringLiteral("/.cache/flatpak");
        if (QFileInfo(fpCache).isDir() && MaintenanceEngine::directorySize(fpCache) > 1024 * 1024) {
            const auto [freed, cnt] = MaintenanceEngine::removePathContents(fpCache, 0, ctx.opts.dryRun);
            ctx.summary.freedBytes += freed;
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "~/.cache/flatpak: %1 %2 (%3 files)")
                       .arg(verb, MaintenanceEngine::formatBytes(freed))
                       .arg(cnt));
        }

        if (deep) {
            const QDir varApp(home + QStringLiteral("/.var/app"));
            if (varApp.exists()) {
                qint64 fpFreed = 0;
                int fpCnt = 0;
                const QSet<QString> &safeSubs = safeFlatpakCacheSubdirs();
                for (const QString &appDir : varApp.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name)) {
                    const QDir cacheRoot(varApp.filePath(appDir) + QStringLiteral("/cache"));
                    if (!cacheRoot.exists()) {
                        continue;
                    }
                    for (const QString &sub : cacheRoot.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                        if (safeSubs.contains(sub)) {
                            const auto [fb, fc] =
                                MaintenanceEngine::removePathContents(cacheRoot.filePath(sub), 0, ctx.opts.dryRun);
                            fpFreed += fb;
                            fpCnt += fc;
                        }
                    }
                }
                if (fpFreed > 0) {
                    ctx.summary.freedBytes += fpFreed;
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Safe Flatpak app caches (~/.var/app/*/cache): %1 %2 (%3 files)")
                               .arg(verb, MaintenanceEngine::formatBytes(fpFreed))
                               .arg(fpCnt));
                }
            }
        }
    }

    if (ctx.isCanceled()) {
        return changes;
    }

    // 3. Safe user caches
    struct CacheTarget {
        QString label;
        QString path;
        int minAgeDays;
    };
    QVector<CacheTarget> targets = {
        {deep ? QCoreApplication::translate("MaintenanceEngine", "All thumbnails") : QCoreApplication::translate("MaintenanceEngine", "Old thumbnails (>30d)"),
         home + QStringLiteral("/.cache/thumbnails"),
         deep ? 0 : 30},
        {QCoreApplication::translate("MaintenanceEngine", "Fish XBPS completion cache"), home + QStringLiteral("/.cache/fish/xbps-repo-pkgs"), 0},
        {QCoreApplication::translate("MaintenanceEngine", "AppStream cache"), home + QStringLiteral("/.cache/appstream"), deep ? 0 : 30},
    };
    if (deep) {
        targets.append({QCoreApplication::translate("MaintenanceEngine", "Mesa shader cache"), home + QStringLiteral("/.cache/mesa_shader_cache"), 0});
        targets.append({QCoreApplication::translate("MaintenanceEngine", "Mesa shader cache DB"), home + QStringLiteral("/.cache/mesa_shader_cache_db"), 0});
        targets.append({QCoreApplication::translate("MaintenanceEngine", "NVIDIA shader cache"), home + QStringLiteral("/.cache/nvidia/GLCache"), 0});
        const QDir cacheDir(home + QStringLiteral("/.cache"));
        for (const QString &qtSc : cacheDir.entryList({QStringLiteral("qtshadercache*")}, QDir::Dirs | QDir::NoDotAndDotDot)) {
            targets.append({QCoreApplication::translate("MaintenanceEngine", "Qt shader cache (%1)").arg(qtSc), cacheDir.filePath(qtSc), 0});
        }
    }

    for (const CacheTarget &t : targets) {
        if (ctx.isCanceled()) {
            return changes;
        }
        const QFileInfo fi(t.path);
        if (!fi.exists() || fi.isSymLink()) {
            continue;
        }
        if (fi.isFile()) {
            const qint64 sz = fi.size();
            if (!ctx.opts.dryRun) {
                QFile::remove(t.path);
            }
            ctx.summary.freedBytes += sz;
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "%1: %2 %3").arg(t.label, verb, MaintenanceEngine::formatBytes(sz)));
        } else if (fi.isDir()) {
            const auto [freed, cnt] = MaintenanceEngine::removePathContents(t.path, t.minAgeDays, ctx.opts.dryRun);
            if (freed > 0 || cnt > 0) {
                ctx.summary.freedBytes += freed;
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "%1: %2 %3 (%4 files)")
                           .arg(t.label, verb, MaintenanceEngine::formatBytes(freed))
                           .arg(cnt));
            }
        }
    }

    // 4. KDE icon caches in deep mode
    if (deep) {
        for (const QString &iconCache : {home + QStringLiteral("/.cache/icon-cache.kcache"),
                                         home + QStringLiteral("/.local/share/icons/hicolor/icon-theme.cache")}) {
            const QFileInfo fi(iconCache);
            if (fi.isFile() && !fi.isSymLink()) {
                const qint64 sz = fi.size();
                if (!ctx.opts.dryRun) {
                    QFile::remove(iconCache);
                }
                ctx.summary.freedBytes += sz;
                kdeCachesTouched = true;
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "KDE icon cache (%1): %2 %3")
                           .arg(fi.fileName(), verb, MaintenanceEngine::formatBytes(sz)));
            }
        }
    }

    // 5. Stale user temp files in /tmp (>3 days)
    {
        const uid_t myUid = ::getuid();
        const qint64 cutoffSecs = QDateTime::currentSecsSinceEpoch() - (3LL * 86400LL);
        qint64 tmpFreed = 0;
        int tmpCnt = 0;
        const QStringList skipPrefixes = {
            QStringLiteral("ssh-"), QStringLiteral("dbus-"), QStringLiteral("plasma"),
            QStringLiteral("xauth"), QStringLiteral("wayland"), QStringLiteral("pulse"),
            QStringLiteral("pipewire"),
        };
        QDir tmpDir(QStringLiteral("/tmp"));
        for (const QString &name : tmpDir.entryList(QDir::Files | QDir::Hidden | QDir::System)) {
            bool skip = false;
            for (const QString &pref : skipPrefixes) {
                if (name.startsWith(pref)) {
                    skip = true;
                    break;
                }
            }
            if (skip) {
                continue;
            }
            const QString fp = tmpDir.filePath(name);
            struct stat st {};
            if (::lstat(QFile::encodeName(fp).constData(), &st) != 0) {
                continue;
            }
            if (st.st_uid != myUid || !S_ISREG(st.st_mode)) {
                continue;
            }
            if (st.st_mtime < cutoffSecs) {
                if (!ctx.opts.dryRun) {
                    QFile::remove(fp);
                }
                tmpFreed += st.st_size;
                tmpCnt++;
            }
        }
        if (tmpCnt > 0) {
            ctx.summary.freedBytes += tmpFreed;
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Stale user temp files in /tmp: %1 %2 (%3 files)")
                       .arg(verb, MaintenanceEngine::formatBytes(tmpFreed))
                       .arg(tmpCnt));
        }
    }

    if (ctx.isCanceled()) {
        return changes;
    }

    // 6. User Trash (with confirmation)
    const QString trashFiles = home + QStringLiteral("/.local/share/Trash/files");
    const QString trashInfo = home + QStringLiteral("/.local/share/Trash/info");
    const qint64 trashSz = MaintenanceEngine::directorySize(trashFiles);
    if (trashSz > 0) {
        if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Empty user Trash (%1)?").arg(MaintenanceEngine::formatBytes(trashSz)), deep)) {
            const auto [f1, c1] = MaintenanceEngine::removePathContents(trashFiles, 0, ctx.opts.dryRun);
            MaintenanceEngine::removePathContents(trashInfo, 0, ctx.opts.dryRun);
            ctx.summary.freedBytes += f1;
            ctx.ok(QCoreApplication::translate("MaintenanceEngine", "User Trash emptied: %1 %2 (%3 items)")
                       .arg(verb, MaintenanceEngine::formatBytes(f1))
                       .arg(c1));
        }
    }

    if (ctx.isCanceled()) {
        return changes;
    }

    // 7. Shell & terminal command histories in deep mode (opt-in confirmation, default No)
    if (deep) {
        const QStringList userHistCandidates = {
            home + QStringLiteral("/.local/share/fish/fish_history"),
            home + QStringLiteral("/.bash_history"),
            home + QStringLiteral("/.local/state/bash/history"),
            home + QStringLiteral("/.zsh_history"),
            home + QStringLiteral("/.local/state/zsh/history"),
            home + QStringLiteral("/.histfile"),
            home + QStringLiteral("/.sh_history"),
            home + QStringLiteral("/.python_history"),
            home + QStringLiteral("/.local/state/python_history"),
            home + QStringLiteral("/.lesshst"),
            home + QStringLiteral("/.sqlite_history"),
            home + QStringLiteral("/.node_repl_history"),
            home + QStringLiteral("/.gdb_history"),
        };
        QVector<QPair<QString, qint64>> foundUserHist;
        for (const QString &hp : userHistCandidates) {
            const QFileInfo fi(hp);
            if (fi.isFile() && !fi.isSymLink() && fi.size() > 0) {
                foundUserHist.append(qMakePair(hp, fi.size()));
            }
        }

        QVector<QPair<QString, qint64>> foundRootHist;
        if (ctx.canUseSudo()) {
            const QStringList rootHistCandidates = {
                QStringLiteral("/root/.bash_history"),
                QStringLiteral("/root/.local/share/fish/fish_history"),
                QStringLiteral("/root/.zsh_history"),
                QStringLiteral("/root/.sh_history"),
                QStringLiteral("/root/.python_history"),
                QStringLiteral("/root/.lesshst"),
            };
            QStringList shArgs = {
                QStringLiteral("-c"),
                QStringLiteral("for f in \"$@\"; do [ -f \"$f\" ] && [ -s \"$f\" ] && printf \"%s\\t%s\\n\" \"$(stat -c %s \"$f\" 2>/dev/null || echo 0)\" \"$f\"; done"),
                QStringLiteral("_"),
            };
            shArgs.append(rootHistCandidates);
            const CmdResult probe = ctx.runCmd(QStringLiteral("sh"), shArgs, true, 15000);
            if (probe.exitCode == 0) {
                for (const QString &ln : probe.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                    const int tab = ln.indexOf(QLatin1Char('\t'));
                    if (tab > 0) {
                        const qint64 sz = ln.left(tab).trimmed().toLongLong();
                        const QString rp = ln.mid(tab + 1).trimmed();
                        if (sz > 0 && !rp.isEmpty()) {
                            foundRootHist.append(qMakePair(rp, sz));
                        }
                    }
                }
            }
        }

        const int totalFiles = foundUserHist.size() + foundRootHist.size();
        qint64 totalBytes = 0;
        QStringList names;
        for (const auto &p : foundUserHist) {
            totalBytes += p.second;
            names.append(QFileInfo(p.first).fileName());
        }
        for (const auto &p : foundRootHist) {
            totalBytes += p.second;
            names.append(QStringLiteral("root:") + QFileInfo(p.first).fileName());
        }
        if (totalFiles > 0) {
            QString preview = names.mid(0, 4).join(QStringLiteral(", "));
            if (names.size() > 4) {
                preview += QCoreApplication::translate("MaintenanceEngine", ", +%1 more").arg(names.size() - 4);
            }
            if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Clear all shell & terminal command histories (%1 file(s), %2: %3)?")
                                .arg(totalFiles)
                                .arg(MaintenanceEngine::formatBytes(totalBytes), preview),
                            false)) {
                int clearedCnt = 0;
                qint64 clearedBytes = 0;
                QStringList clearedDetails;
                for (const auto &p : foundUserHist) {
                    if (ctx.opts.dryRun) {
                        clearedCnt++;
                        clearedBytes += p.second;
                        clearedDetails.append(QStringLiteral("%1 (%2)").arg(p.first, MaintenanceEngine::formatBytes(p.second)));
                    } else {
                        if (QFileInfo(p.first).fileName() == QLatin1String("fish_history")
                            && !QStandardPaths::findExecutable(QStringLiteral("fish")).isEmpty()) {
                            ctx.runCmd(QStringLiteral("fish"), {QStringLiteral("-c"), QStringLiteral("history clear")}, false, 15000);
                        }
                        QFile f(p.first);
                        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                            f.close();
                            clearedCnt++;
                            clearedBytes += p.second;
                            clearedDetails.append(QStringLiteral("%1 (%2)").arg(p.first, MaintenanceEngine::formatBytes(p.second)));
                        } else {
                            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Could not clear %1: %2").arg(p.first, f.errorString()));
                        }
                    }
                }
                for (const auto &p : foundRootHist) {
                    if (ctx.opts.dryRun) {
                        clearedCnt++;
                        clearedBytes += p.second;
                        clearedDetails.append(QStringLiteral("%1 (%2)").arg(p.first, MaintenanceEngine::formatBytes(p.second)));
                    } else {
                        const CmdResult trRes = ctx.runCmd(QStringLiteral("truncate"), {QStringLiteral("-s"), QStringLiteral("0"), p.first}, true, 15000);
                        if (trRes.exitCode == 0) {
                            clearedCnt++;
                            clearedBytes += p.second;
                            clearedDetails.append(QStringLiteral("%1 (%2)").arg(p.first, MaintenanceEngine::formatBytes(p.second)));
                        } else {
                            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Could not clear %1: %2").arg(p.first, trRes.stdErr.trimmed()));
                        }
                    }
                }
                if (clearedCnt > 0) {
                    ctx.summary.freedBytes += clearedBytes;
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Shell & terminal command histories: %1 %2 (%3 file(s))")
                               .arg(verb, MaintenanceEngine::formatBytes(clearedBytes))
                               .arg(clearedCnt));
                    for (const QString &d : clearedDetails) {
                        ctx.detail(d);
                    }
                }
            } else {
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "Kept shell & terminal command histories"));
            }
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Shell & terminal command histories already empty"));
        }
    }

    if (ctx.isCanceled()) {
        return changes;
    }

    // 8. SSD/NVMe TRIM in deep mode
    if (deep && !QStandardPaths::findExecutable(QStringLiteral("fstrim")).isEmpty() && ctx.canUseSudo()) {
        QStringList trimTargets = {QStringLiteral("/")};
        const QString mounts = readTrimmedFile(QStringLiteral("/proc/mounts"));
        if (mounts.contains(QStringLiteral(" /boot/efi "))) {
            trimTargets.append(QStringLiteral("/boot/efi"));
        }
        if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Run fstrim on %1?").arg(trimTargets.join(QStringLiteral(" & "))), true)) {
            for (const QString &mnt : trimTargets) {
                if (ctx.isCanceled()) {
                    return changes;
                }
                if (ctx.opts.dryRun) {
                    ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would run: sudo fstrim -v %1").arg(mnt));
                } else {
                    const CmdResult trRes = ctx.runCmd(QStringLiteral("fstrim"), {QStringLiteral("-v"), mnt}, true, 60000);
                    if (trRes.canceled) {
                        return changes;
                    }
                    if (trRes.exitCode == 0) {
                        changes.storageChanged = true;
                        ctx.ok(QCoreApplication::translate("MaintenanceEngine", "fstrim: %1").arg(trRes.stdOut.trimmed()));
                    } else {
                        const QString err = trRes.stdErr.trimmed().isEmpty() ? trRes.stdOut.trimmed() : trRes.stdErr.trimmed();
                        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "fstrim %1 failed: %2").arg(mnt, err));
                    }
                }
            }
        }
    }

    if (!ctx.opts.dryRun && ctx.summary.freedBytes > 0) {
        changes.storageChanged = true;
    }
    if (kdeCachesTouched && !ctx.opts.dryRun) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "KDE icon caches cleared — if any launcher icons look stale, refresh KDE Plasma via Quick Update."));
    }
    ctx.notifyProgress();
    return changes;
}

// ---------------------------------------------------------------------------
// Quick Update (XBPS + Flatpak + Native KDE Plasma Refresh + Initramfs & GRUB)
// ---------------------------------------------------------------------------

void runQuickUpdate(RunContext &ctx)
{
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "System & Flatpak Updates"));

    // 1a. Void Linux XBPS system update
    if (QStandardPaths::findExecutable(QStringLiteral("xbps-install")).isEmpty()) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "xbps-install not found — skipping system package update"));
    } else if (ctx.opts.dryRun) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would update system packages: sudo xbps-install -Suy"));
    } else if (ctx.opts.noSudo && ::geteuid() != 0) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Skipping XBPS system update (No sudo enabled: root privileges required)"));
    } else if (!ctx.canUseSudo()) {
        ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Could not obtain sudo privileges — skipping XBPS system update"));
    } else if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Update Void Linux system packages (sudo xbps-install -Suy)?"), true)) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Running sudo xbps-install -Suy (this may take a moment)…"));
        QSet<QString> seenDl, seenPlanned;
        QStringList plannedPkgs;
        int shownCount = 0;

        auto streamHandler = [&](const QString &ln) {
            const QStringList msgs = MaintenanceEngine::parseXbpsStreamLine(
                ln, seenDl, seenPlanned, plannedPkgs, ctx.opts.verbose);
            for (const QString &m : msgs) {
                ++shownCount;
                ctx.detail(m);
            }
        };

        CmdResult res = ctx.runStreamCmd(
            QStringLiteral("xbps-install"), {QStringLiteral("-Suy")}, true, 600000, streamHandler);
        if (res.canceled) {
            return;
        }

        if (res.exitCode != 0
            && (res.stdOut.contains(QStringLiteral("xbps-install -u xbps"))
                || res.stdOut.contains(QStringLiteral("must be updated"), Qt::CaseInsensitive))) {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Updating xbps package manager first (sudo xbps-install -Suy xbps)…"));
            QSet<QString> selfDl, selfPlanned;
            QStringList selfPkgs;
            const CmdResult selfRes = ctx.runStreamCmd(
                QStringLiteral("xbps-install"),
                {QStringLiteral("-Suy"), QStringLiteral("xbps")},
                true,
                300000,
                [&](const QString &ln) {
                    const QStringList msgs = MaintenanceEngine::parseXbpsStreamLine(
                        ln, selfDl, selfPlanned, selfPkgs, ctx.opts.verbose);
                    for (const QString &m : msgs) {
                        ++shownCount;
                        ctx.detail(m);
                    }
                });
            if (selfRes.canceled) {
                return;
            }
            if (selfRes.exitCode == 0) {
                ctx.info(QCoreApplication::translate("MaintenanceEngine", "Resuming full system update (sudo xbps-install -Suy)…"));
                res = ctx.runStreamCmd(
                    QStringLiteral("xbps-install"), {QStringLiteral("-Suy")}, true, 600000, streamHandler);
                if (res.canceled) {
                    return;
                }
            } else {
                res = selfRes;
            }
        }

        ctx.invalidateXbpsListCache();
        if (res.exitCode == 0) {
            const QString low = res.stdOut.toLower();
            const bool hasTx = !plannedPkgs.isEmpty()
                || low.contains(QStringLiteral("updated successfully"))
                || low.contains(QStringLiteral("installed successfully"))
                || low.contains(QStringLiteral("removed successfully"))
                || low.contains(QStringLiteral("downloaded,"));
            if (!hasTx || low.contains(QStringLiteral("up to date"))) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "System packages already up to date (xbps-install -Suy)"));
            } else if (!plannedPkgs.isEmpty()) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "System packages updated cleanly (xbps-install -Suy · %1 package(s))")
                           .arg(plannedPkgs.size()));
            } else {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "System packages updated cleanly (xbps-install -Suy)"));
            }
        } else {
            const QStringList lines = res.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
            const QString tail = lines.isEmpty() ? QCoreApplication::translate("MaintenanceEngine", "exit code %1").arg(res.exitCode) : lines.last();
            ctx.crit(QCoreApplication::translate("MaintenanceEngine", "XBPS system update failed: %1").arg(tail));
            if (shownCount == 0) {
                const int start = qMax(0, lines.size() - 8);
                for (int i = start; i < lines.size(); ++i) {
                    ctx.detail(lines[i]);
                }
            }
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Skipped XBPS system update"));
    }

    if (ctx.isCanceled()) {
        return;
    }

    // 1b. Flatpak updates
    if (QStandardPaths::findExecutable(QStringLiteral("flatpak")).isEmpty()) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Flatpak not installed — skipping Flatpak update"));
    } else if (ctx.opts.dryRun) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would update Flatpak apps and runtimes: flatpak update"));
    } else if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Update Flatpak applications and runtimes (flatpak update)?"), true)) {
        QList<QPair<QString, bool>> scopes;
        if (!ctx.opts.noSudo || ::geteuid() == 0) {
            if (ctx.canUseSudo()) {
                scopes.append({QStringLiteral("--system"), true});
            } else {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Skipping system Flatpak update (sudo unavailable)"));
            }
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "No-sudo mode: skipping system Flatpak update (checking user scope only)"));
        }
        scopes.append({QStringLiteral("--user"), false});

        for (const auto &sc : scopes) {
            if (ctx.isCanceled()) {
                return;
            }
            const QString scopeName = sc.first.mid(2);
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Checking Flatpak updates (%1)…").arg(scopeName));
            QHash<QString, QPair<QString, QString>> opsMap;
            QSet<QString> emittedPlan, emittedProg, emittedDone;
            int shownCount = 0;
            const CmdResult res = ctx.runStreamCmd(
                QStringLiteral("flatpak"),
                {QStringLiteral("update"), sc.first, QStringLiteral("-y")},
                sc.second,
                600000,
                [&](const QString &ln) {
                    const QStringList msgs = MaintenanceEngine::parseFlatpakStreamLine(
                        ln, opsMap, emittedPlan, emittedProg, emittedDone, ctx.opts.verbose);
                    for (const QString &m : msgs) {
                        ++shownCount;
                        ctx.detail(m);
                    }
                });
            if (res.canceled) {
                return;
            }
            const QStringList lines = res.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
            if (res.exitCode == 0) {
                if (res.stdOut.contains(QStringLiteral("nothing to do"), Qt::CaseInsensitive) && opsMap.isEmpty()) {
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Flatpak (%1): already up to date").arg(scopeName));
                } else if (!opsMap.isEmpty()) {
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Flatpak (%1): updated cleanly (%2 package(s))")
                               .arg(scopeName)
                               .arg(opsMap.size()));
                } else {
                    ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Flatpak (%1): updated cleanly").arg(scopeName));
                }
            } else {
                const QString tail = lines.isEmpty() ? QCoreApplication::translate("MaintenanceEngine", "exit code %1").arg(res.exitCode) : lines.last();
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Flatpak update (%1) failed: %2").arg(scopeName, tail));
                if (shownCount == 0) {
                    const int start = qMax(0, lines.size() - 6);
                    for (int i = start; i < lines.size(); ++i) {
                        ctx.detail(lines[i]);
                    }
                }
            }
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Skipped Flatpak update"));
    }

    if (ctx.isCanceled()) {
        return;
    }

    // 1c. Built-in native KDE Plasma 6 refresh (universal — no external Fish script required!)
    if (KdeRefreshEngine::canRefreshInCurrentSession()) {
        if (ctx.opts.dryRun) {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would run built-in KDE Plasma refresh (ksycoca6, icon caches, kded6 & plasmashell)"));
        } else if (::geteuid() == 0) {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Skipping KDE Plasma refresh: must run in regular user session, not as root"));
        } else if (ctx.confirm(
                       QCoreApplication::translate("MaintenanceEngine", "Refresh KDE Plasma desktop (rebuilds ksycoca6/icon caches and restarts kded6 + plasmashell)?"),
                       true)) {
            const KdeRefreshEngine::RefreshResult refresh = KdeRefreshEngine::refreshKdeDesktop();
            for (const QString &ln : refresh.logLines) {
                ctx.detail(ln.trimmed());
            }
            if (refresh.executed) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "KDE Plasma refreshed (ksycoca6, kded6, and plasmashell reloaded)"));
            } else {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "KDE Plasma refresh could not complete in this session"));
            }
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Skipped KDE Plasma refresh"));
        }
    }

    if (ctx.isCanceled()) {
        return;
    }

    // 1d. Post-update stale library check via xcheckrestart (xtools)
    if (!ctx.opts.dryRun && ctx.canUseSudo()
        && !QStandardPaths::findExecutable(QStringLiteral("xcheckrestart")).isEmpty()) {
        const CmdResult xcr = ctx.runCmd(QStringLiteral("xcheckrestart"), {}, true, 30000);
        if (!xcr.canceled && xcr.exitCode == 0) {
            QStringList stale;
            for (const QString &ln : xcr.stdOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                const QString t = ln.trimmed();
                if (!t.isEmpty()) {
                    stale.append(t);
                }
            }
            if (!stale.isEmpty()) {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "xcheckrestart: %1 running process(es) need a restart after package updates:")
                             .arg(stale.size()));
                for (const QString &s : stale.mid(0, 15)) {
                    ctx.detail(s, s, ExclusionScope::Check, true);
                }
            } else {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "xcheckrestart: no running processes using outdated libraries"));
            }
        }
    }

    if (ctx.isCanceled()) {
        return;
    }

    // 2. Boot maintenance: Initramfs & GRUB (dynamic multi-kernel detection)
    ctx.section(QCoreApplication::translate("MaintenanceEngine", "Boot Maintenance (Initramfs & GRUB)"));

    const QVector<InstalledKernelInfo> installedKernels = MaintenanceEngine::detectInstalledKernels();
    const QString kver = kernelRelease();
    QStringList kernelLabels;
    for (const InstalledKernelInfo &k : installedKernels) {
        kernelLabels.append(k.isRunning
                                ? (k.kver + QStringLiteral(" (running)"))
                                : k.kver);
    }
    ctx.info(QCoreApplication::translate("MaintenanceEngine", "Running kernel: %1 · Detected installed kernel(s): %2")
                 .arg(kver, kernelLabels.isEmpty() ? kver : kernelLabels.join(QStringLiteral(", "))));

    QString grubProg;
    QStringList grubArgs;
    QString grubDesc;
    if (!QStandardPaths::findExecutable(QStringLiteral("update-grub")).isEmpty()) {
        grubProg = QStringLiteral("update-grub");
        grubDesc = QStringLiteral("update-grub");
    } else if (!QStandardPaths::findExecutable(QStringLiteral("grub-mkconfig")).isEmpty()
               && QFileInfo(QStringLiteral("/boot/grub")).isDir()) {
        grubProg = QStringLiteral("grub-mkconfig");
        grubArgs = {QStringLiteral("-o"), QStringLiteral("/boot/grub/grub.cfg")};
        grubDesc = QStringLiteral("grub-mkconfig -o /boot/grub/grub.cfg");
    }

    if (ctx.opts.dryRun) {
        if (!installedKernels.isEmpty()) {
            for (const InstalledKernelInfo &k : installedKernels) {
                if (!k.commandDisplay.isEmpty()) {
                    ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Available initramfs target (%1): sudo %2")
                                 .arg(k.kver, k.commandDisplay));
                }
            }
        } else {
            ctx.warn(QCoreApplication::translate("MaintenanceEngine", "No installed Linux kernels with xbps-reconfigure or dracut were detected"));
        }
        if (!grubProg.isEmpty()) {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "[dry-run] Would update GRUB: sudo %1").arg(grubDesc));
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "GRUB not installed — skipping GRUB update"));
        }
        return;
    }

    if (ctx.opts.noSudo && ::geteuid() != 0) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "Cannot regenerate initramfs or update GRUB with No sudo enabled"));
        return;
    }
    if (!ctx.canUseSudo()) {
        ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Could not obtain sudo privileges — skipping boot maintenance"));
        return;
    }

    // Choose which installed kernel(s) to regenerate initramfs for
    QVector<InstalledKernelInfo> targets;
    if (installedKernels.isEmpty()) {
        ctx.warn(QCoreApplication::translate("MaintenanceEngine", "No installed Linux kernels with xbps-reconfigure or dracut were detected"));
    } else if (ctx.opts.assumeYes || !ctx.cb.onSelectKernels) {
        // Auto-confirm mode: select the running kernel (or first detected)
        for (const InstalledKernelInfo &k : installedKernels) {
            if (k.isRunning && !k.program.isEmpty()) {
                targets.append(k);
                break;
            }
        }
        if (targets.isEmpty() && !installedKernels.first().program.isEmpty()) {
            targets.append(installedKernels.first());
        }
    } else {
        targets = ctx.cb.onSelectKernels(installedKernels);
    }

    if (!targets.isEmpty()) {
        for (const InstalledKernelInfo &k : targets) {
            if (ctx.isCanceled()) {
                return;
            }
            if (k.program.isEmpty()) {
                ctx.warn(QCoreApplication::translate("MaintenanceEngine", "No initramfs generator (xbps-reconfigure or dracut) available for kernel %1").arg(k.kver));
                continue;
            }
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Regenerating initramfs for kernel %1 (sudo %2)…")
                         .arg(k.kver, k.commandDisplay));
            const CmdResult res = ctx.runCmd(k.program, k.args, true, 300000);
            if (res.canceled) {
                return;
            }
            if (res.exitCode == 0) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "Initramfs regenerated cleanly for %1 (%2)")
                           .arg(k.kver, k.commandDisplay));
                if (ctx.opts.verbose) {
                    for (const QString &ln : (res.stdOut + QLatin1Char('\n') + res.stdErr).split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                        ctx.detail(ln.trimmed());
                    }
                }
            } else {
                const QStringList lines = (res.stdErr + QLatin1Char('\n') + res.stdOut).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
                const QString tail = lines.isEmpty() ? QCoreApplication::translate("MaintenanceEngine", "exit code %1").arg(res.exitCode) : lines.last().trimmed();
                ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Failed to regenerate initramfs for %1 (%2): %3")
                             .arg(k.kver, k.commandDisplay, tail));
            }
        }
    } else if (!installedKernels.isEmpty()) {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "Skipped initramfs regeneration"));
    }

    if (ctx.isCanceled()) {
        return;
    }

    if (!grubProg.isEmpty()) {
        if (ctx.confirm(QCoreApplication::translate("MaintenanceEngine", "Update GRUB configuration using '%1'?").arg(grubDesc), true)) {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Running sudo %1…").arg(grubDesc));
            const CmdResult res = ctx.runCmd(grubProg, grubArgs, true, 120000);
            if (res.canceled) {
                return;
            }
            if (res.exitCode == 0) {
                ctx.ok(QCoreApplication::translate("MaintenanceEngine", "GRUB configuration updated cleanly (%1)").arg(grubDesc));
                for (const QString &raw : (res.stdOut + QLatin1Char('\n') + res.stdErr).split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                    const QString ln = raw.trimmed();
                    if (ctx.opts.verbose || ln.startsWith(QStringLiteral("Found "))
                        || ln.startsWith(QStringLiteral("Generating"), Qt::CaseInsensitive)
                        || ln.startsWith(QStringLiteral("done"), Qt::CaseInsensitive)) {
                        ctx.detail(ln);
                    }
                }
            } else {
                const QStringList lines = (res.stdErr + QLatin1Char('\n') + res.stdOut).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
                const QString tail = lines.isEmpty() ? QCoreApplication::translate("MaintenanceEngine", "exit code %1").arg(res.exitCode) : lines.last().trimmed();
                ctx.crit(QCoreApplication::translate("MaintenanceEngine", "Failed to update GRUB (%1): %2").arg(grubDesc, tail));
            }
        } else {
            ctx.info(QCoreApplication::translate("MaintenanceEngine", "Skipped GRUB update"));
        }
    } else {
        ctx.info(QCoreApplication::translate("MaintenanceEngine", "GRUB not installed — skipping GRUB update"));
    }
}

QList<int> kernelVersionKey(const QString &kver)
{
    QList<int> nums;
    static const QRegularExpression numRe(QStringLiteral("(\\d+)"));
    QRegularExpressionMatchIterator it = numRe.globalMatch(kver);
    while (it.hasNext() && nums.size() < 5) {
        nums.append(it.next().captured(1).toInt());
    }
    return nums;
}
} // namespace

// ---------------------------------------------------------------------------
// Public Static Helpers & Entry Point
// ---------------------------------------------------------------------------

QString MaintenanceEngine::modeKey(MaintenanceMode mode)
{
    switch (mode) {
    case MaintenanceMode::Check:
        return QStringLiteral("check");
    case MaintenanceMode::Clean:
        return QStringLiteral("clean");
    case MaintenanceMode::Full:
        return QStringLiteral("full");
    case MaintenanceMode::Logs:
        return QStringLiteral("logs");
    case MaintenanceMode::Gpu:
        return QStringLiteral("gpu");
    case MaintenanceMode::QuickUpdate:
        return QStringLiteral("update");
    }
    return QStringLiteral("check");
}

bool MaintenanceEngine::modeSupportsDeep(MaintenanceMode mode)
{
    return mode == MaintenanceMode::Clean || mode == MaintenanceMode::Full;
}

bool MaintenanceEngine::modeSupportsDryRunAndYes(MaintenanceMode mode)
{
    return mode == MaintenanceMode::Clean || mode == MaintenanceMode::Full
        || mode == MaintenanceMode::QuickUpdate;
}

bool MaintenanceEngine::modeSupportsShowExcluded(MaintenanceMode mode)
{
    return mode == MaintenanceMode::Check || mode == MaintenanceMode::Full
        || mode == MaintenanceMode::Logs;
}

bool MaintenanceEngine::modeBenefitsFromSudo(MaintenanceMode mode, bool dryRun)
{
    if (mode == MaintenanceMode::Gpu) {
        return false;
    }
    if ((mode == MaintenanceMode::Clean || mode == MaintenanceMode::QuickUpdate) && dryRun) {
        return false;
    }
    return true;
}

QStringList MaintenanceEngine::parseUnconfiguredXbpsPackages(const QString &xbpsQueryListOutput)
{
    QStringList out;
    for (const QString &raw : xbpsQueryListOutput.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QStringList cols = raw.simplified().split(QLatin1Char(' '));
        if (cols.size() >= 2 && cols[0] != QLatin1String("ii")) {
            out.append(QStringLiteral("%1 (%2)").arg(cols[1], cols[0]));
        }
    }
    return out;
}

QVector<InstalledKernelInfo> MaintenanceEngine::detectInstalledKernelsFromData(
    const QString &runningKver,
    const QStringList &moduleDirEntries,
    const QStringList &bootVmlinuzFiles,
    const QString &xbpsQueryListOutput,
    bool hasXbpsReconfigure,
    bool hasDracut)
{
    static const QRegularExpression kverRe(QStringLiteral("^\\d+\\.\\d+(?:\\.\\d+)?(?:[-_+.~][A-Za-z0-9._-]+)?$"));
    static const QRegularExpression xbpsKernelPkgRe(
        QStringLiteral("^linux(?:\\d+\\.\\d+(?:-(?:rt|zen|cachyos|tkg|hardened|asahi|rpi))?|-(?:lts|mainline|zen|rt|tkg|cachyos|hardened))$"));

    // Parse installed Void kernel packages from `xbps-query -l` -> pkgVer -> pkgName
    QHash<QString, QString> pkgByExactVer;
    QHash<QString, QPair<QString, QString>> pkgBySeries; // "6.18" -> (pkgName, pkgVer)
    QSet<QString> discoveredKvers;

    for (const QString &raw : xbpsQueryListOutput.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QStringList cols = raw.simplified().split(QLatin1Char(' '));
        if (cols.size() < 2 || cols[0] != QLatin1String("ii")) {
            continue;
        }
        const QString pkgver = cols[1];
        const int lastDash = pkgver.lastIndexOf(QLatin1Char('-'));
        if (lastDash <= 0 || lastDash + 1 >= pkgver.size()) {
            continue;
        }
        const QString pkgName = pkgver.left(lastDash);
        const QString ver = pkgver.mid(lastDash + 1);
        if (!xbpsKernelPkgRe.match(pkgName).hasMatch()) {
            continue;
        }
        pkgByExactVer.insert(ver, pkgName);
        static const QRegularExpression seriesRe(QStringLiteral("^(\\d+\\.\\d+)"));
        const QRegularExpressionMatch sm = seriesRe.match(ver);
        if (sm.hasMatch()) {
            pkgBySeries.insert(sm.captured(1), qMakePair(pkgName, ver));
        }
        if (kverRe.match(ver).hasMatch()) {
            discoveredKvers.insert(ver);
        }
    }

    for (const QString &entry : moduleDirEntries) {
        const QString t = entry.trimmed();
        if (kverRe.match(t).hasMatch()) {
            discoveredKvers.insert(t);
        }
    }

    for (const QString &fn : bootVmlinuzFiles) {
        const QString base = QFileInfo(fn.trimmed()).fileName();
        if (base.startsWith(QStringLiteral("vmlinuz-"))) {
            const QString v = base.mid(8).trimmed();
            if (kverRe.match(v).hasMatch()) {
                discoveredKvers.insert(v);
            }
        }
    }

    if (!runningKver.trimmed().isEmpty()) {
        discoveredKvers.insert(runningKver.trimmed());
    }

    QVector<InstalledKernelInfo> result;
    result.reserve(discoveredKvers.size());

    static const QRegularExpression seriesRe(QStringLiteral("^(\\d+\\.\\d+)"));
    for (const QString &kv : discoveredKvers) {
        InstalledKernelInfo info;
        info.kver = kv;
        info.isRunning = (!runningKver.isEmpty() && kv == runningKver.trimmed());

        if (pkgByExactVer.contains(kv)) {
            info.xbpsPackage = pkgByExactVer.value(kv);
        } else {
            const QRegularExpressionMatch sm = seriesRe.match(kv);
            if (sm.hasMatch() && pkgBySeries.contains(sm.captured(1))) {
                const auto pair = pkgBySeries.value(sm.captured(1));
                // Only bind XBPS package if this kver matches its installed version
                // (older leftover revisions in /lib/modules use dracut --kver instead!)
                if (pair.second == kv) {
                    info.xbpsPackage = pair.first;
                }
            }
        }

        if (hasXbpsReconfigure && !info.xbpsPackage.isEmpty()) {
            info.program = QStringLiteral("xbps-reconfigure");
            info.args = {QStringLiteral("-f"), info.xbpsPackage};
            info.commandDisplay = QStringLiteral("xbps-reconfigure -f ") + info.xbpsPackage;
        } else if (hasDracut) {
            info.program = QStringLiteral("dracut");
            info.args = {QStringLiteral("--force"), QStringLiteral("--kver"), info.kver};
            info.commandDisplay = QStringLiteral("dracut --force --kver ") + info.kver;
        }
        result.append(info);
    }

    // Sort: running kernel first, then newest kernel version first
    std::sort(result.begin(), result.end(), [](const InstalledKernelInfo &a, const InstalledKernelInfo &b) {
        if (a.isRunning != b.isRunning) {
            return a.isRunning;
        }
        const QList<int> ka = kernelVersionKey(a.kver);
        const QList<int> kb = kernelVersionKey(b.kver);
        const int n = qMax(ka.size(), kb.size());
        for (int i = 0; i < n; ++i) {
            const int va = i < ka.size() ? ka[i] : 0;
            const int vb = i < kb.size() ? kb[i] : 0;
            if (va != vb) {
                return va > vb;
            }
        }
        return a.kver > b.kver;
    });

    return result;
}

QVector<InstalledKernelInfo> MaintenanceEngine::detectInstalledKernels()
{
    const QString running = kernelRelease();

    QStringList moduleEntries;
    for (const QString &modRoot : {QStringLiteral("/lib/modules"), QStringLiteral("/usr/lib/modules")}) {
        const QDir d(modRoot);
        if (d.exists()) {
            moduleEntries.append(d.entryList(QDir::Dirs | QDir::NoDotAndDotDot));
        }
    }

    QStringList bootFiles;
    const QDir bootDir(QStringLiteral("/boot"));
    if (bootDir.exists()) {
        bootFiles = bootDir.entryList({QStringLiteral("vmlinuz-*")}, QDir::Files);
    }

    QString xbpsListOut;
    const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
    if (!xbpsQuery.isEmpty()) {
        QProcess proc;
        proc.start(xbpsQuery, {QStringLiteral("-l")});
        if (proc.waitForFinished(8000) && proc.exitCode() == 0) {
            xbpsListOut = QString::fromUtf8(proc.readAllStandardOutput());
        }
    }

    const bool hasReconf = !QStandardPaths::findExecutable(QStringLiteral("xbps-reconfigure")).isEmpty();
    const bool hasDracut = !QStandardPaths::findExecutable(QStringLiteral("dracut")).isEmpty();

    return detectInstalledKernelsFromData(running, moduleEntries, bootFiles, xbpsListOut, hasReconf, hasDracut);
}

QString MaintenanceEngine::formatBytes(qint64 bytes)
{
    double val = static_cast<double>(qMax<qint64>(0, bytes));
    const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    int idx = 0;
    while (val >= 1024.0 && idx < 4) {
        val /= 1024.0;
        ++idx;
    }
    if (idx == 0) {
        return QStringLiteral("%1 B").arg(static_cast<qint64>(val));
    }
    return QStringLiteral("%1 %2").arg(QString::number(val, 'f', 1), QString::fromLatin1(units[idx]));
}

bool MaintenanceEngine::isErrorLogLine(const QString &normLine)
{
    static const QRegularExpression errRe(
        QStringLiteral("\\b(emerg|alert|crit|critical|err|error|fail|failed|segfault|oom-killer|"
                       "out of memory|call trace|kernel panic|bug:|i/o error|corrupt|btrfs.*error|"
                       "nvrm:.*xid\\b|nvrm:.*error|gpu has fallen off|read-only file system|bad magic|"
                       "dbus.*failed|crash)\\b"),
        QRegularExpression::CaseInsensitiveOption);
    return errRe.match(normLine).hasMatch();
}

bool MaintenanceEngine::isWarnLogLine(const QString &normLine)
{
    static const QRegularExpression warnRe(
        QStringLiteral("\\b(warn|warning|throttl|overheat|timeout|timed out|hung_task|"
                       "watchdog|resetting|firmware.*fail|inotify|too many open files)\\b"),
        QRegularExpression::CaseInsensitiveOption);
    return warnRe.match(normLine).hasMatch();
}

QString MaintenanceEngine::detectRootFsType(const QString &procMountsContent)
{
    for (const QString &ln : procMountsContent.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QStringList parts = ln.split(QLatin1Char(' '));
        if (parts.size() >= 3 && parts[1] == QLatin1String("/")) {
            return parts[2];
        }
    }
    return {};
}

MaintenanceHostProfile MaintenanceEngine::probeHostProfile()
{
    MaintenanceHostProfile p;
    p.hostname = MaintenanceDatabase::currentHostName();
    p.kernel = kernelRelease();
    p.rootFs = detectRootFsType(readTrimmedFile(QStringLiteral("/proc/mounts")));
    p.hasFlatpak = !QStandardPaths::findExecutable(QStringLiteral("flatpak")).isEmpty();

    const QDir psDir(QStringLiteral("/sys/class/power_supply"));
    p.hasBattery = !psDir.entryList({QStringLiteral("BAT*")}, QDir::Dirs | QDir::NoDotAndDotDot).isEmpty();

    const QDir drmDir(QStringLiteral("/sys/class/drm"));
    static const QRegularExpression cardRe(QStringLiteral("^card\\d+$"));
    for (const QString &entry : drmDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name)) {
        if (!cardRe.match(entry).hasMatch()) {
            continue;
        }
        const QString devPath = drmDir.filePath(entry) + QStringLiteral("/device");
        const QString vendor = vendorNameForPciId(readTrimmedFile(devPath + QStringLiteral("/vendor")));
        const QFileInfo drvLink(devPath + QStringLiteral("/driver"));
        const QString driver = drvLink.isSymLink() ? QFileInfo(drvLink.symLinkTarget()).fileName() : QString();
        if (!vendor.isEmpty() || !driver.isEmpty()) {
            p.gpus.append(driver.isEmpty() ? vendor : QStringLiteral("%1 (%2)").arg(vendor, driver));
        }
    }
    return p;
}

qint64 MaintenanceEngine::directorySize(const QString &path)
{
    return AppPathResolver::computePathSize(path);
}

QPair<qint64, int> MaintenanceEngine::removePathContents(const QString &dirPath, int minAgeDays, bool dryRun)
{
    const QFileInfo rootInfo(dirPath);
    if (!rootInfo.exists() || !rootInfo.isDir() || rootInfo.isSymLink()) {
        return {0, 0};
    }

    const bool useCutoff = minAgeDays > 0;
    const qint64 cutoffSecs = useCutoff ? (QDateTime::currentSecsSinceEpoch() - static_cast<qint64>(minAgeDays) * 86400LL) : 0;

    qint64 freed = 0;
    int removed = 0;
    QStringList subdirs;

    QDirIterator it(dirPath,
                    QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString fp = it.next();
        struct stat st {};
        if (::lstat(QFile::encodeName(fp).constData(), &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            subdirs.append(fp);
            continue;
        }
        if (useCutoff && st.st_mtime > cutoffSecs) {
            continue;
        }
        const qint64 sz = S_ISLNK(st.st_mode) ? 0 : static_cast<qint64>(st.st_size);
        if (!dryRun) {
            QFile::remove(fp);
        }
        freed += sz;
        removed++;
    }

    // Remove emptied subdirectories deepest-first
    std::sort(subdirs.begin(), subdirs.end(), [](const QString &a, const QString &b) {
        return a.size() > b.size();
    });
    for (const QString &sd : subdirs) {
        if (!dryRun) {
            QDir().rmdir(sd);
        }
    }

    return {freed, removed};
}

void MaintenanceEngine::rollbackSectionDelta(MaintenanceSummary &summary, const MaintenanceSectionDelta &delta)
{
    summary.okCount = qMax(0, summary.okCount - delta.okCount);
    summary.warnCount = qMax(0, summary.warnCount - delta.warnCount);
    summary.critCount = qMax(0, summary.critCount - delta.critCount);
    summary.excludedCheckCount = qMax(0, summary.excludedCheckCount - delta.excludedCheckCount);
    summary.excludedLogCount = qMax(0, summary.excludedLogCount - delta.excludedLogCount);
    summary.excludedXbpsCount = qMax(0, summary.excludedXbpsCount - delta.excludedXbpsCount);

    for (auto it = delta.exclusionHits.constBegin(); it != delta.exclusionHits.constEnd(); ++it) {
        const int remaining = summary.exclusionHits.value(it.key(), 0) - it.value();
        if (remaining <= 0) {
            summary.exclusionHits.remove(it.key());
        } else {
            summary.exclusionHits[it.key()] = remaining;
        }
    }

    if (!delta.sectionTitle.isEmpty()) {
        QVector<MaintenanceSuppressedFinding> kept;
        kept.reserve(summary.suppressedFindings.size());
        for (const MaintenanceSuppressedFinding &sf : summary.suppressedFindings) {
            if (sf.section != delta.sectionTitle) {
                kept.append(sf);
            }
        }
        summary.suppressedFindings = std::move(kept);
    }

    summary.exclusionSampleLists.clear();
    for (const MaintenanceSuppressedFinding &sf : summary.suppressedFindings) {
        if (sf.exclusionId.isEmpty()) {
            continue;
        }
        const QString sample = MaintenanceDatabase::cleanDisplayLine(
            sf.scope == ExclusionScope::Check ? sf.rawText : sf.text);
        if (sample.isEmpty()) {
            continue;
        }
        QStringList &list = summary.exclusionSampleLists[sf.exclusionId];
        if (!list.contains(sample) && list.size() < 100) {
            list.append(sample);
        }
    }

    for (auto it = summary.exclusionSamples.begin(); it != summary.exclusionSamples.end();) {
        if (!summary.exclusionHits.contains(it.key())) {
            it = summary.exclusionSamples.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = summary.exclusionHits.constBegin(); it != summary.exclusionHits.constEnd(); ++it) {
        if (!summary.exclusionSamples.contains(it.key())) {
            const QStringList samples = summary.exclusionSampleLists.value(it.key());
            if (!samples.isEmpty()) {
                summary.exclusionSamples.insert(it.key(), samples.first());
            }
        }
    }
}

void MaintenanceEngine::classifyXbpsPkgdbOutput(const QStringList &lines,
                                                const MaintenanceDatabase &db,
                                                QStringList *realIssuesOut,
                                                QStringList *excludedLinesOut,
                                                QSet<QString> *excludedPkgsOut,
                                                QHash<QString, int> *hitsOut,
                                                QHash<QString, QString> *samplesOut,
                                                QStringList *excludedIdsOut)
{
    static const QRegularExpression summaryRe(QStringLiteral("^ERROR:\\s+([^:\\s]+):\\s+files check FAILED\\.?$"));
    static const QRegularExpression pkgErrRe(QStringLiteral("^ERROR:\\s+([^:\\s]+):"));

    QStringList realIssues;
    QStringList excludedLines;
    QStringList excludedIds;
    QSet<QString> excludedPkgs;
    QHash<QString, QString> pkgToExclId;
    QSet<QString> realIssuePkgs;
    QVector<QPair<QString, QString>> deferredSummaries;

    for (const QString &raw : lines) {
        const QString ln = raw.trimmed();
        if (ln.isEmpty()) {
            continue;
        }

        const QRegularExpressionMatch sumMatch = summaryRe.match(ln);
        if (sumMatch.hasMatch()) {
            deferredSummaries.append(qMakePair(sumMatch.captured(1), ln));
            continue;
        }

        if (const MaintenanceExclusion *excl = db.findMatchingExclusion(ExclusionScope::Xbps, ln)) {
            excludedLines.append(ln);
            excludedIds.append(excl->id);
            const QRegularExpressionMatch pm = pkgErrRe.match(ln);
            if (pm.hasMatch()) {
                excludedPkgs.insert(pm.captured(1));
                pkgToExclId.insert(pm.captured(1), excl->id);
            }
            if (hitsOut) {
                (*hitsOut)[excl->id] = hitsOut->value(excl->id, 0) + 1;
            }
            if (samplesOut && !samplesOut->contains(excl->id)) {
                samplesOut->insert(excl->id, ln);
            }
        } else {
            realIssues.append(ln);
            const QRegularExpressionMatch pm = pkgErrRe.match(ln);
            if (pm.hasMatch()) {
                realIssuePkgs.insert(pm.captured(1));
            }
        }
    }

    for (const auto &pair : deferredSummaries) {
        if (excludedPkgs.contains(pair.first) && !realIssuePkgs.contains(pair.first)) {
            excludedLines.append(pair.second);
            excludedIds.append(pkgToExclId.value(pair.first));
        } else {
            realIssues.append(pair.second);
        }
    }

    if (realIssuesOut) {
        *realIssuesOut = realIssues;
    }
    if (excludedLinesOut) {
        *excludedLinesOut = excludedLines;
    }
    if (excludedPkgsOut) {
        *excludedPkgsOut = excludedPkgs;
    }
    if (excludedIdsOut) {
        *excludedIdsOut = excludedIds;
    }
}

void MaintenanceEngine::analyzeLogBatch(const QString &source,
                                        const QStringList &lines,
                                        const QString &forceLevel,
                                        const MaintenanceDatabase &db,
                                        QHash<QString, QPair<QString, int>> &realErrs,
                                        QStringList &realErrOrder,
                                        QHash<QString, QPair<QString, int>> &realWarns,
                                        QStringList &realWarnOrder,
                                        int &suppressedTotal,
                                        QHash<QString, int> &hitsById,
                                        QHash<QString, QString> &samplesById,
                                        QVector<ExcludedLogItem> *excludedItemsOut)
{
    QHash<QString, int> excludedIndexByKey;
    if (excludedItemsOut) {
        for (int i = 0; i < excludedItemsOut->size(); ++i) {
            const auto &it = (*excludedItemsOut)[i];
            excludedIndexByKey.insert(it.exclusionId + QLatin1Char('|') + it.normLine, i);
        }
    }

    for (const QString &raw : lines) {
        const QString line = raw.trimmed();
        if (line.isEmpty()) {
            continue;
        }
        const QString norm = MaintenanceDatabase::normalizeLogLine(line);
        if (norm.isEmpty()) {
            continue;
        }

        // Only evaluate and count exclusions for lines that would actually be reported as WARN or CRIT.
        const bool isErr = (forceLevel == QLatin1String("err"))
            || line.contains(QStringLiteral(".err:"))
            || line.contains(QStringLiteral(".crit:"))
            || line.contains(QStringLiteral(".emerg:"))
            || line.contains(QStringLiteral(".alert:"))
            || (forceLevel.isEmpty() && isErrorLogLine(norm));
        const bool isWarn = !isErr
            && ((forceLevel == QLatin1String("warn"))
                || line.contains(QStringLiteral(".warn:"))
                || (forceLevel.isEmpty() && isWarnLogLine(norm)));

        if (!isErr && !isWarn) {
            continue;
        }

        const MaintenanceExclusion *excl = db.findMatchingExclusion(ExclusionScope::Log, line);
        if (!excl && norm != line) {
            excl = db.findMatchingExclusion(ExclusionScope::Log, norm);
        }
        if (excl) {
            suppressedTotal++;
            hitsById[excl->id] = hitsById.value(excl->id, 0) + 1;
            if (!samplesById.contains(excl->id)) {
                samplesById.insert(excl->id, QStringLiteral("[%1] %2").arg(source, line));
            }
            if (excludedItemsOut) {
                const QString key = excl->id + QLatin1Char('|') + norm;
                const int existingIdx = excludedIndexByKey.value(key, -1);
                if (existingIdx >= 0) {
                    (*excludedItemsOut)[existingIdx].count += 1;
                    if (isErr) {
                        (*excludedItemsOut)[existingIdx].originalLevel = MaintenanceLevel::Crit;
                    }
                } else {
                    ExcludedLogItem item;
                    item.source = source;
                    item.normLine = norm;
                    item.exclusionId = excl->id;
                    item.originalLevel = isErr ? MaintenanceLevel::Crit : MaintenanceLevel::Warn;
                    item.count = 1;
                    excludedIndexByKey.insert(key, excludedItemsOut->size());
                    excludedItemsOut->append(item);
                }
            }
            continue;
        }

        if (isErr) {
            if (!realErrs.contains(norm)) {
                realErrOrder.append(norm);
                realErrs.insert(norm, qMakePair(source, 1));
            } else {
                realErrs[norm].second += 1;
            }
        } else {
            if (!realWarns.contains(norm)) {
                realWarnOrder.append(norm);
                realWarns.insert(norm, qMakePair(source, 1));
            } else {
                realWarns[norm].second += 1;
            }
        }
    }
}

QStringList MaintenanceEngine::parseXbpsStreamLine(const QString &ln,
                                                   QSet<QString> &seenDownloads,
                                                   QSet<QString> &seenPlanned,
                                                   QStringList &plannedPkgs,
                                                   bool verbose)
{
    static const QRegularExpression tableRe(
        QStringLiteral("^(\\S+)\\s+(update|install|reinstall|remove|downgrade|configure|unpack|hold)\\s+(\\S+)\\s+(\\S+)(?:\\s+(\\S.*))?$"));
    static const QRegularExpression dlPkgRe(QStringLiteral("^([^\\s:]+\\.xbps):\\s*(.+)$"));
    static const QRegularExpression pkgPhaseRe(
        QStringLiteral("^([^\\s:]+):\\s+(updating to .+|installing .+|reinstalling .+|removing .+|unpacking .+|configuring .+|updated successfully\\.|installed successfully\\.|removed successfully\\.|reinstalled successfully\\.|configured successfully\\.)$"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression summaryRe(QStringLiteral("^\\d+\\s+downloaded,\\s+\\d+\\s+installed,\\s+\\d+\\s+updated\\b"));
    static const QRegularExpression repodataNoiseRe(QStringLiteral("repodata:|\\[avg rate:"));

    QStringList out;
    const QRegularExpressionMatch m = tableRe.match(ln);
    if (m.hasMatch()) {
        const QString name = m.captured(1);
        const QString action = m.captured(2);
        const QString curVer = m.captured(3);
        const QString newVer = m.captured(4);
        const QString sizeClean = m.captured(5).trimmed();
        const QString sizePart = (!sizeClean.isEmpty() && sizeClean != QLatin1String("-"))
            ? (QStringLiteral(", ") + sizeClean)
            : QString();
        QString msg;
        if (action == QLatin1String("update") || action == QLatin1String("downgrade")) {
            msg = QStringLiteral("%1: %2 → %3 (%4%5)").arg(name, curVer, newVer, action, sizePart);
        } else if (action == QLatin1String("install") || action == QLatin1String("reinstall")) {
            const QString ver = (newVer != QLatin1String("-")) ? newVer : curVer;
            msg = QStringLiteral("%1: %2 (%3%4)").arg(name, ver, action, sizePart);
        } else if (action == QLatin1String("remove")) {
            msg = QStringLiteral("%1: %2 (remove)").arg(name, curVer);
        } else {
            msg = QStringLiteral("%1: %2 (%3 → %4%5)").arg(name, action, curVer, newVer, sizePart);
        }
        if (!seenPlanned.contains(name)) {
            seenPlanned.insert(name);
            plannedPkgs.append(name);
        }
        out.append(msg);
        return out;
    }

    if (ln.startsWith(QStringLiteral("Size to download:"))) {
        out.append(ln.simplified());
        return out;
    }

    const QRegularExpressionMatch dm = dlPkgRe.match(ln);
    if (dm.hasMatch()) {
        const QString pkgFile = dm.captured(1);
        const QString rest = dm.captured(2);
        if (!seenDownloads.contains(pkgFile)) {
            seenDownloads.insert(pkgFile);
            const QString stem = pkgFile.left(pkgFile.size() - 5);
            const QStringList tokens = rest.simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);
            const QString suffix = tokens.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(tokens.first());
            out.append(QStringLiteral("Downloading %1%2").arg(stem, suffix));
        }
        return out;
    }

    if (pkgPhaseRe.match(ln).hasMatch() || summaryRe.match(ln).hasMatch()
        || ln.startsWith(QStringLiteral("ERROR:")) || ln.startsWith(QStringLiteral("WARNING:"))
        || ln.contains(QStringLiteral("must be updated"), Qt::CaseInsensitive)) {
        out.append(ln);
        return out;
    }

    if (verbose && !repodataNoiseRe.match(ln).hasMatch()) {
        out.append(ln);
    }
    return out;
}

QStringList MaintenanceEngine::parseFlatpakStreamLine(const QString &ln,
                                                      QHash<QString, QPair<QString, QString>> &opsMap,
                                                      QSet<QString> &emittedPlan,
                                                      QSet<QString> &emittedProgress,
                                                      QSet<QString> &emittedDone,
                                                      bool verbose)
{
    static const QRegularExpression tableRowRe(
        QStringLiteral("^(\\d+)\\.\\s+(?:\\[([^\\]]*)\\]\\s+)?(\\S+)\\s+(\\S+)\\s+([iurd])\\s+(\\S+)(?:\\s+(.*))?$"));
    static const QRegularExpression progressRe(
        QStringLiteral("^(Updating|Installing|Uninstalling|Removing|Downgrading)\\s+(\\d+)/(\\d+)(?:…|\\.\\.\\.)?(?:\\s+(\\d+%))?"));
    static const QRegularExpression headerRe(QStringLiteral("^ID\\s+Branch\\s+Op\\b"));
    static const QRegularExpression spinnerRe(QStringLiteral("^[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏█▓▒░─━\\s\\d%/.KMGB]+$"));

    QStringList out;
    const QString low = ln.toLower();
    if (low.startsWith(QStringLiteral("looking for updates")) || low == QLatin1String("nothing to do.")
        || headerRe.match(ln).hasMatch()) {
        return out;
    }

    const QRegularExpressionMatch rm = tableRowRe.match(ln);
    if (rm.hasMatch()) {
        const QString idx = rm.captured(1);
        const QString mark = rm.captured(2).trimmed();
        const QString appId = rm.captured(3);
        const QString branch = rm.captured(4);
        const QString opCode = rm.captured(5);
        const QString dlClean = rm.captured(7).simplified();
        QString opWord = opCode;
        if (opCode == QLatin1String("u")) opWord = QStringLiteral("update");
        else if (opCode == QLatin1String("i")) opWord = QStringLiteral("install");
        else if (opCode == QLatin1String("r")) opWord = QStringLiteral("remove");
        else if (opCode == QLatin1String("d")) opWord = QStringLiteral("downgrade");

        opsMap.insert(idx, qMakePair(appId, branch));
        const QString dlPart = dlClean.isEmpty() ? QString() : (QStringLiteral(", ") + dlClean);
        if (!mark.isEmpty()) {
            if (!emittedDone.contains(idx)) {
                emittedDone.insert(idx);
                out.append(QStringLiteral("[%1] %2 (%3, %4%5)").arg(mark, appId, branch, opWord, dlPart));
            }
        } else if (!emittedPlan.contains(idx)) {
            emittedPlan.insert(idx);
            out.append(QStringLiteral("[%1] %2 (%3, %4%5)").arg(idx, appId, branch, opWord, dlPart));
        }
        return out;
    }

    const QRegularExpressionMatch pm = progressRe.match(ln);
    if (pm.hasMatch()) {
        const QString verb = pm.captured(1);
        const QString idx = pm.captured(2);
        const QString total = pm.captured(3);
        const QString key = QStringLiteral("%1:%2/%3").arg(verb, idx, total);
        if (!emittedProgress.contains(key)) {
            emittedProgress.insert(key);
            if (opsMap.contains(idx)) {
                const auto pair = opsMap.value(idx);
                out.append(QStringLiteral("%1 %2/%3: %4 (%5)…").arg(verb, idx, total, pair.first, pair.second));
            } else {
                out.append(QStringLiteral("%1 %2/%3…").arg(verb, idx, total));
            }
        }
        return out;
    }

    if (ln == QLatin1String("Updates complete.") || ln == QLatin1String("Changes complete.")
        || ln.startsWith(QStringLiteral("Info:")) || ln.startsWith(QStringLiteral("Warning:"))
        || ln.startsWith(QStringLiteral("Error:")) || ln.startsWith(QStringLiteral("error:"))
        || ln.startsWith(QStringLiteral("warning:"))) {
        out.append(ln);
        return out;
    }

    if (verbose && !spinnerRe.match(ln).hasMatch()) {
        out.append(ln);
    }
    return out;
}

MaintenanceSummary MaintenanceEngine::run(const MaintenanceOptions &options,
                                          const MaintenanceDatabase &db,
                                          const MaintenanceCallbacks &callbacks)
{
    RunContext ctx{options, db, callbacks, MaintenanceSummary(), QString(), false};
    ctx.summary.detectedProfile = probeHostProfile();

    // Determine sudo availability once
    if (::geteuid() == 0) {
        ctx.sudoAvailable = true;
    } else if (!options.noSudo) {
        if (!options.sudoPassword.isEmpty()) {
            ctx.sudoAvailable = true;
        } else if (!QStandardPaths::findExecutable(QStringLiteral("sudo")).isEmpty()) {
            QProcess probe;
            probe.start(QStringLiteral("sudo"), {QStringLiteral("-n"), QStringLiteral("true")});
            ctx.sudoAvailable = probe.waitForFinished(3000) && probe.exitCode() == 0;
        }
    }

    QStringList flagsSummary;
    if (modeSupportsDeep(options.mode) && options.deep) flagsSummary << QStringLiteral("--deep");
    if (modeSupportsDryRunAndYes(options.mode) && options.dryRun) flagsSummary << QStringLiteral("--dry-run");
    if (modeSupportsDryRunAndYes(options.mode) && options.assumeYes) flagsSummary << QStringLiteral("--yes");
    if (options.noSudo) flagsSummary << QStringLiteral("--no-sudo");
    if (modeSupportsShowExcluded(options.mode) && options.showExcluded) flagsSummary << QStringLiteral("--show-excluded");
    if (options.verbose) flagsSummary << QStringLiteral("--verbose");

    ctx.log(MaintenanceLogLevel::Info,
            QStringLiteral("Starting Maintenance (%1%2) on %3 · Kernel %4")
                .arg(modeKey(options.mode),
                     flagsSummary.isEmpty() ? QString() : (QStringLiteral(" ") + flagsSummary.join(QLatin1Char(' '))),
                     ctx.summary.detectedProfile.hostname,
                     ctx.summary.detectedProfile.kernel));

    switch (options.mode) {
    case MaintenanceMode::Gpu:
        checkDkmsGpuAndSession(ctx, true);
        if (!ctx.isCanceled()) checkFlatpak(ctx);
        break;
    case MaintenanceMode::QuickUpdate:
        runQuickUpdate(ctx);
        break;
    case MaintenanceMode::Logs:
        checkLogs(ctx, 50);
        break;
    case MaintenanceMode::Check:
        checkKernelAndHardware(ctx);
        if (!ctx.isCanceled()) checkServicesAndSecurity(ctx);
        if (!ctx.isCanceled()) checkDkmsGpuAndSession(ctx, false);
        if (!ctx.isCanceled()) checkStorageAndMemory(ctx);
        if (!ctx.isCanceled()) checkTuningAndPlasma(ctx);
        if (!ctx.isCanceled()) checkXbps(ctx);
        if (!ctx.isCanceled()) checkFlatpak(ctx);
        if (!ctx.isCanceled()) checkLogs(ctx, 20);
        break;
    case MaintenanceMode::Clean: {
        const CleanupChanges changes = runCleanup(ctx);
        if (!ctx.isCanceled() && !options.dryRun && changes.socklogRotated) {
            ctx.log(MaintenanceLogLevel::Info,
                    QCoreApplication::translate("MaintenanceEngine", "Re-scanning active socklog files after rotation…"));
            checkLogs(ctx, 20, false);
        }
        break;
    }
    case MaintenanceMode::Full:
        ctx.runTrackedSection(QStringLiteral("kernel"), [&]() { checkKernelAndHardware(ctx); });
        if (!ctx.isCanceled()) checkServicesAndSecurity(ctx);
        if (!ctx.isCanceled()) checkDkmsGpuAndSession(ctx, false);
        if (!ctx.isCanceled()) ctx.runTrackedSection(QStringLiteral("storage"), [&]() { checkStorageAndMemory(ctx); });
        if (!ctx.isCanceled()) checkTuningAndPlasma(ctx);
        if (!ctx.isCanceled()) ctx.runTrackedSection(QStringLiteral("xbps"), [&]() { checkXbps(ctx); });
        if (!ctx.isCanceled()) ctx.runTrackedSection(QStringLiteral("flatpak"), [&]() { checkFlatpak(ctx); });
        if (!ctx.isCanceled()) ctx.runTrackedSection(QStringLiteral("logs"), [&]() { checkLogs(ctx, 20, true); });
        if (!ctx.isCanceled()) {
            const CleanupChanges changes = runCleanup(ctx);
            if (!ctx.isCanceled() && !options.dryRun) {
                if (changes.kernelsPurged) {
                    ctx.rescanTrackedSection(QStringLiteral("kernel"), [&]() { checkKernelAndHardware(ctx); });
                }
                if (!ctx.isCanceled() && changes.storageChanged
                    && (ctx.sectionHadIssue(QStringLiteral("storage"))
                        || ctx.summary.freedBytes >= 100LL * 1024LL * 1024LL)) {
                    ctx.rescanTrackedSection(QStringLiteral("storage"), [&]() { checkStorageAndMemory(ctx); });
                }
                if (!ctx.isCanceled() && (changes.xbpsReconfigured || changes.xbpsOrphansRemoved)) {
                    ctx.rescanTrackedSection(QStringLiteral("xbps"), [&]() { checkXbps(ctx); });
                }
                if (!ctx.isCanceled() && changes.flatpakRemoved) {
                    ctx.rescanTrackedSection(QStringLiteral("flatpak"), [&]() { checkFlatpak(ctx); });
                }
                if (!ctx.isCanceled() && changes.socklogRotated) {
                    ctx.rescanTrackedSection(QStringLiteral("logs"), [&]() { checkLogs(ctx, 20, true); });
                }
            }
        }
        break;
    }

    if (ctx.isCanceled()) {
        ctx.summary.canceled = true;
        ctx.summary.statusKey = QStringLiteral("CANCELLED");
        ctx.log(MaintenanceLogLevel::Warning, QCoreApplication::translate("MaintenanceEngine", "Maintenance job cancelled by user."));
        ctx.notifyProgress();
        return ctx.summary;
    }

    ctx.summary.completed = true;
    if (ctx.summary.critCount > 0) {
        ctx.summary.statusKey = QStringLiteral("NEEDS ATTENTION");
    } else if (ctx.summary.warnCount > 0) {
        ctx.summary.statusKey = QStringLiteral("WARNINGS FOUND");
    } else {
        ctx.summary.statusKey = QStringLiteral("SYSTEM HEALTHY");
    }

    QString summaryLine = QStringLiteral("Summary: %1 · %2 OK · %3 WARN · %4 CRIT")
                              .arg(ctx.summary.statusKey)
                              .arg(ctx.summary.okCount)
                              .arg(ctx.summary.warnCount)
                              .arg(ctx.summary.critCount);
    if (ctx.summary.totalExcludedCount() > 0) {
        summaryLine += QStringLiteral(" · %1 excluded").arg(ctx.summary.totalExcludedCount());
    }
    if (ctx.summary.hasFreed) {
        summaryLine += QStringLiteral(" · %1: %2")
                           .arg(ctx.summary.dryRunFreed ? QStringLiteral("Would free") : QStringLiteral("Space freed"),
                                formatBytes(ctx.summary.freedBytes));
    }
    ctx.log(ctx.summary.critCount > 0
                ? MaintenanceLogLevel::Error
                : (ctx.summary.warnCount > 0 ? MaintenanceLogLevel::Warning : MaintenanceLogLevel::Success),
            summaryLine);
    ctx.notifyProgress();
    return ctx.summary;
}
