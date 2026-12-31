#include "runitserviceengine.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest>

namespace
{
bool writeTextFile(const QString &path, const QString &text)
{
    QFileInfo fi(path);
    if (!QDir().mkpath(fi.absolutePath())) {
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text | QIODevice::Truncate)) {
        return false;
    }
    return f.write(text.toUtf8()) >= 0;
}

bool writeRawFile(const QString &path, const QByteArray &bytes)
{
    QFileInfo fi(path);
    if (!QDir().mkpath(fi.absolutePath())) {
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    return f.write(bytes) == bytes.size();
}
} // namespace

class TestRunitServiceEngine : public QObject
{
    Q_OBJECT

private slots:
    void validateServiceNamesAndFiles();
    void parseSvStatusFormats();
    void parseXbpsOwnersAndScripts();
    void discoverServicesAliasesBrokenLinksAndProc();
    void evaluateDiagnosticsAndPreviewConflicts();
    void readServiceScriptsAndSocklogLogs();
    void formattingAndCliPreview();
};

void TestRunitServiceEngine::validateServiceNamesAndFiles()
{
    QVERIFY(RunitServiceEngine::isValidServiceName(QStringLiteral("dbus")));
    QVERIFY(RunitServiceEngine::isValidServiceName(QStringLiteral("NetworkManager")));
    QVERIFY(RunitServiceEngine::isValidServiceName(QStringLiteral("socklog-unix")));
    QVERIFY(RunitServiceEngine::isValidServiceName(QStringLiteral("agetty-tty1")));
    QVERIFY(RunitServiceEngine::isValidServiceName(QStringLiteral("dhcpcd-eth0")));
    QVERIFY(RunitServiceEngine::isValidServiceName(QStringLiteral("my_service.1@host")));

    QVERIFY(!RunitServiceEngine::isValidServiceName(QString()));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral(".")));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral("..")));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral("../etc/passwd")));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral("dbus/run")));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral("-rf")));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral(".hidden")));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral("dbus;rm -rf /")));
    QVERIFY(!RunitServiceEngine::isValidServiceName(QStringLiteral("dbus space")));

    QVERIFY(RunitServiceEngine::isValidServiceFile(QStringLiteral("run")));
    QVERIFY(RunitServiceEngine::isValidServiceFile(QStringLiteral("finish")));
    QVERIFY(RunitServiceEngine::isValidServiceFile(QStringLiteral("check")));
    QVERIFY(RunitServiceEngine::isValidServiceFile(QStringLiteral("conf")));
    QVERIFY(RunitServiceEngine::isValidServiceFile(QStringLiteral("log/run")));
    QVERIFY(RunitServiceEngine::isValidServiceFile(QStringLiteral("down")));
    QVERIFY(!RunitServiceEngine::isValidServiceFile(QStringLiteral("../shadow")));
    QVERIFY(!RunitServiceEngine::isValidServiceFile(QStringLiteral("/etc/passwd")));
    QVERIFY(!RunitServiceEngine::isValidServiceFile(QStringLiteral("supervise/control")));
}

void TestRunitServiceEngine::parseSvStatusFormats()
{
    RunitSvStatusEntry e;

    QVERIFY(RunitServiceEngine::parseSvStatusLine(
        QStringLiteral("run: /var/service/dbus: (pid 612) 4820s; run: log: (pid 611) 4819s"), &e));
    QCOMPARE(e.serviceName, QStringLiteral("dbus"));
    QCOMPARE(e.state, RunitRunState::Running);
    QCOMPARE(e.pid, 612);
    QCOMPARE(e.uptimeSeconds, 4820);
    QVERIFY(e.hasLogStatus);
    QCOMPARE(e.logState, RunitRunState::Running);
    QCOMPARE(e.logPid, 611);
    QCOMPARE(e.logUptimeSeconds, 4819);

    QVERIFY(RunitServiceEngine::parseSvStatusLine(
        QStringLiteral("down: /var/service/bluetoothd: 120s, normally up"), &e));
    QCOMPARE(e.serviceName, QStringLiteral("bluetoothd"));
    QCOMPARE(e.state, RunitRunState::Down);
    QCOMPARE(e.pid, 0);
    QCOMPARE(e.uptimeSeconds, 120);
    QVERIFY(!e.hasLogStatus);

    QVERIFY(RunitServiceEngine::parseSvStatusLine(
        QStringLiteral("down: /var/service/chronyd: 7s, want up"), &e));
    QCOMPARE(e.state, RunitRunState::WantUp);

    QVERIFY(RunitServiceEngine::parseSvStatusLine(
        QStringLiteral("run: /var/service/acpid: (pid 901) 12s, paused"), &e));
    QCOMPARE(e.state, RunitRunState::Paused);
    QCOMPARE(e.pid, 901);

    QVERIFY(RunitServiceEngine::parseSvStatusLine(
        QStringLiteral("run: /var/service/acpid: (pid 901) 12s, want down"), &e));
    QCOMPARE(e.state, RunitRunState::WantDown);

    QVERIFY(RunitServiceEngine::parseSvStatusLine(
        QStringLiteral("finish: /var/service/foo: (pid 902) 3s"), &e));
    QCOMPARE(e.state, RunitRunState::Finish);
    QCOMPARE(e.pid, 902);
    QCOMPARE(e.uptimeSeconds, 3);

    QVERIFY(RunitServiceEngine::parseSvStatusLine(
        QStringLiteral("warning: /var/service/bar: unable to open supervise/ok: file does not exist"), &e));
    QCOMPARE(e.serviceName, QStringLiteral("bar"));
    QCOMPARE(e.state, RunitRunState::Unknown);

    const QString batch = QStringLiteral(
        "run: /var/service/dbus: (pid 500) 100s\n"
        "down: /var/service/sshd: 42s\n");
    const auto map = RunitServiceEngine::parseSvStatusOutput(batch);
    QCOMPARE(map.size(), 2);
    QCOMPARE(map.value(QStringLiteral("dbus")).pid, 500);
    QCOMPARE(map.value(QStringLiteral("sshd")).state, RunitRunState::Down);
}

void TestRunitServiceEngine::parseXbpsOwnersAndScripts()
{
    const QString xbpsOut = QStringLiteral(
        "NetworkManager-1.58.1_2: /etc/sv/NetworkManager/log/run (regular file)\n"
        "NetworkManager-1.58.1_2: /etc/sv/NetworkManager/run (regular file)\n"
        "bluez-5.88_1: /etc/sv/bluetoothd/run (regular file)\n"
        "eudev-3.2.14_2: /etc/sv/udevd/run (regular file)\n");
    const auto owners = RunitServiceEngine::parseXbpsOwnerOutput(xbpsOut);
    QCOMPARE(owners.value(QStringLiteral("NetworkManager")), QStringLiteral("NetworkManager"));
    QCOMPARE(owners.value(QStringLiteral("bluetoothd")), QStringLiteral("bluez"));
    QCOMPARE(owners.value(QStringLiteral("udevd")), QStringLiteral("eudev"));

    const QString runScript = QStringLiteral(
        "#!/bin/sh\n"
        "exec 2>&1\n"
        "[ -r conf ] && . ./conf\n"
        "exec dbus-daemon --system --nofork --nopidfile\n");
    QCOMPARE(RunitServiceEngine::extractExecSummary(runScript),
             QStringLiteral("dbus-daemon --system --nofork --nopidfile"));

    QCOMPARE(RunitServiceEngine::detectSvlogdDirFromLogRun(
                 QStringLiteral("#!/bin/sh\nexec svlogd -tt /var/log/myservice\n")),
             QStringLiteral("/var/log/myservice"));
    QVERIFY(RunitServiceEngine::detectSvlogdDirFromLogRun(
                QStringLiteral("#!/bin/sh\nexec svlogd -tt /var/log/../etc\n"))
                .isEmpty());
    QVERIFY(RunitServiceEngine::detectSvlogdDirFromLogRun(
                QStringLiteral("#!/bin/sh\nexec vlogger -t dbus -p daemon\n"))
                .isEmpty());
}

void TestRunitServiceEngine::discoverServicesAliasesBrokenLinksAndProc()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());

    const QString svDir = tmp.filePath(QStringLiteral("sv"));
    const QString svcDir = tmp.filePath(QStringLiteral("service"));
    const QString procDir = tmp.filePath(QStringLiteral("proc"));
    const QString sockDir = tmp.filePath(QStringLiteral("socklog"));
    QVERIFY(QDir().mkpath(svDir));
    QVERIFY(QDir().mkpath(svcDir));
    QVERIFY(QDir().mkpath(procDir));

    // 1. dbus (enabled, running via simulated /proc)
    QVERIFY(writeTextFile(svDir + QStringLiteral("/dbus/run"),
                          QStringLiteral("#!/bin/sh\nexec 2>&1\nexec dbus-daemon --system --nofork\n")));
    QVERIFY(writeTextFile(svDir + QStringLiteral("/dbus/check"), QStringLiteral("#!/bin/sh\nexit 0\n")));
    QVERIFY(writeTextFile(svDir + QStringLiteral("/dbus/log/run"), QStringLiteral("#!/bin/sh\nexec vlogger -t dbus\n")));
    QVERIFY(QFile::link(svDir + QStringLiteral("/dbus"), svcDir + QStringLiteral("/dbus")));

    // 2. chronyd (disabled) + ntpd alias -> chronyd
    QVERIFY(writeTextFile(svDir + QStringLiteral("/chronyd/run"),
                          QStringLiteral("#!/bin/sh\nexec chronyd -n -u chrony\n")));
    QVERIFY(writeTextFile(svDir + QStringLiteral("/chronyd/conf"), QStringLiteral("OPTS=\"\"\n")));
    QVERIFY(QFile::link(svDir + QStringLiteral("/chronyd"), svDir + QStringLiteral("/ntpd")));

    // 3. manual-svc (enabled with down file -> EnabledDown)
    QVERIFY(writeTextFile(svDir + QStringLiteral("/manual-svc/run"), QStringLiteral("#!/bin/sh\nexec sleep 999\n")));
    QVERIFY(writeTextFile(svDir + QStringLiteral("/manual-svc/down"), QString()));
    QVERIFY(QFile::link(svDir + QStringLiteral("/manual-svc"), svcDir + QStringLiteral("/manual-svc")));

    // 4. agetty-tty1 (enabled TTY template)
    QVERIFY(writeTextFile(svDir + QStringLiteral("/agetty-tty1/run"), QStringLiteral("#!/bin/sh\nexec agetty tty1\n")));
    QVERIFY(QFile::link(svDir + QStringLiteral("/agetty-tty1"), svcDir + QStringLiteral("/agetty-tty1")));

    // 5. broken symlink in /var/service
    QVERIFY(QFile::link(svDir + QStringLiteral("/nonexistent-svc"), svcDir + QStringLiteral("/dead-link")));

    // Simulated /proc for runsv dbus (pid 200) -> dbus-daemon (pid 201) + vlogger (pid 202)
    QVERIFY(writeTextFile(procDir + QStringLiteral("/uptime"), QStringLiteral("1000.50 2000.00\n")));
    // Field 22 (0-based index 19 after ') ') = starttime ticks = 10000 -> ~100s after boot => uptime ~900s
    QVERIFY(writeTextFile(procDir + QStringLiteral("/200/stat"),
                          QStringLiteral("200 (runsv) S 1 200 200 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n")));
    QVERIFY(writeRawFile(procDir + QStringLiteral("/200/cmdline"), QByteArray("runsv\0dbus\0", 11)));
    QVERIFY(writeTextFile(procDir + QStringLiteral("/201/stat"),
                          QStringLiteral("201 (dbus-daemon) S 200 201 201 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 10000 0 0\n")));
    QVERIFY(writeTextFile(procDir + QStringLiteral("/201/status"),
                          QStringLiteral("Name:\tdbus-daemon\nVmRSS:\t   4096 kB\n")));
    QVERIFY(writeTextFile(procDir + QStringLiteral("/202/stat"),
                          QStringLiteral("202 (vlogger) S 200 202 202 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 10000 0 0\n")));

    RunitServiceEngine engine(svDir, svcDir, procDir, sockDir);
    const QVector<RunitServiceInfo> list = engine.scanServices(false);

    auto findByName = [&](const QString &name) -> const RunitServiceInfo * {
        for (const RunitServiceInfo &s : list) {
            if (s.name == name) {
                return &s;
            }
        }
        return nullptr;
    };

    const RunitServiceInfo *dbus = findByName(QStringLiteral("dbus"));
    QVERIFY(dbus != nullptr);
    QCOMPARE(dbus->startup, RunitStartupState::Enabled);
    QCOMPARE(dbus->runState, RunitRunState::Running);
    QCOMPARE(dbus->runsvPid, 200);
    QCOMPARE(dbus->pid, 201);
    QCOMPARE(dbus->logPid, 202);
    QCOMPARE(dbus->memoryBytes, 4096ll * 1024ll);
    QVERIFY(dbus->uptimeSeconds >= 0);
    QVERIFY(dbus->hasRunScript);
    QVERIFY(dbus->hasCheckScript);
    QVERIFY(dbus->hasLogService);
    QVERIFY(dbus->isProtected);

    const RunitServiceInfo *ntpd = findByName(QStringLiteral("ntpd"));
    QVERIFY(ntpd != nullptr);
    QVERIFY(ntpd->isAlias);
    QCOMPARE(ntpd->aliasTarget, QStringLiteral("chronyd"));
    QCOMPARE(ntpd->startup, RunitStartupState::Disabled);

    const RunitServiceInfo *manual = findByName(QStringLiteral("manual-svc"));
    QVERIFY(manual != nullptr);
    QCOMPARE(manual->startup, RunitStartupState::EnabledDown);
    QVERIFY(manual->hasDownFile);

    const RunitServiceInfo *tty = findByName(QStringLiteral("agetty-tty1"));
    QVERIFY(tty != nullptr);
    QVERIFY(tty->isTemplateOrTty);
    QVERIFY(tty->isProtected);

    const RunitServiceInfo *dead = findByName(QStringLiteral("dead-link"));
    QVERIFY(dead != nullptr);
    QCOMPARE(dead->startup, RunitStartupState::BrokenSymlink);
    QVERIFY(dead->hasCriticalIssue());
}

void TestRunitServiceEngine::evaluateDiagnosticsAndPreviewConflicts()
{
    auto makeSvc = [](const QString &name, RunitStartupState st) {
        RunitServiceInfo s;
        s.name = name;
        s.startup = st;
        return s;
    };

    // Baseline healthy system: dbus + udevd + NetworkManager + socklog-unix + nanoklogd + chronyd + sddm
    QVector<RunitServiceInfo> base = {
        makeSvc(QStringLiteral("dbus"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("udevd"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("NetworkManager"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("socklog-unix"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("nanoklogd"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("chronyd"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("sddm"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("ufw"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("elogind"), RunitStartupState::Disabled),
        makeSvc(QStringLiteral("dhcpcd"), RunitStartupState::Disabled),
        makeSvc(QStringLiteral("firewalld"), RunitStartupState::Disabled),
        makeSvc(QStringLiteral("lightdm"), RunitStartupState::Disabled),
        makeSvc(QStringLiteral("openntpd"), RunitStartupState::Disabled),
        makeSvc(QStringLiteral("rsyslogd"), RunitStartupState::Disabled),
    };
    RunitServiceEngine::evaluateDiagnostics(base);

    for (const RunitServiceInfo &s : base) {
        QVERIFY2(s.issues.isEmpty(), qPrintable(s.name));
    }
    QVERIFY(base[0].isProtected); // dbus
    QVERIFY(base[1].isProtected); // udevd
    QVERIFY(base[6].isProtected); // enabled sddm

    auto hasIssueCode = [](const QVector<RunitServiceIssue> &issues, const QString &code) {
        for (const RunitServiceIssue &i : issues) {
            if (i.code == code) {
                return true;
            }
        }
        return false;
    };

    // Preview conflicts BEFORE enabling conflicting services
    QVERIFY(hasIssueCode(RunitServiceEngine::previewEnableConflicts(QStringLiteral("elogind"), base),
                         QStringLiteral("elogind-with-dbus")));
    QVERIFY(hasIssueCode(RunitServiceEngine::previewEnableConflicts(QStringLiteral("dhcpcd"), base),
                         QStringLiteral("network-conflict")));
    QVERIFY(hasIssueCode(RunitServiceEngine::previewEnableConflicts(QStringLiteral("firewalld"), base),
                         QStringLiteral("firewall-conflict")));
    QVERIFY(hasIssueCode(RunitServiceEngine::previewEnableConflicts(QStringLiteral("lightdm"), base),
                         QStringLiteral("dm-conflict")));
    QVERIFY(hasIssueCode(RunitServiceEngine::previewEnableConflicts(QStringLiteral("openntpd"), base),
                         QStringLiteral("ntp-conflict")));
    QVERIFY(hasIssueCode(RunitServiceEngine::previewEnableConflicts(QStringLiteral("rsyslogd"), base),
                         QStringLiteral("syslog-conflict")));

    // socklog-unix without nanoklogd + enabled service verified down
    QVector<RunitServiceInfo> broken = {
        makeSvc(QStringLiteral("socklog-unix"), RunitStartupState::Enabled),
        makeSvc(QStringLiteral("bluetoothd"), RunitStartupState::Enabled),
    };
    broken[1].verifiedBySv = true;
    broken[1].runState = RunitRunState::Down;
    RunitServiceEngine::evaluateDiagnostics(broken);
    QVERIFY(hasIssueCode(broken[0].issues, QStringLiteral("socklog-missing-nanoklogd")));
    QVERIFY(hasIssueCode(broken[1].issues, QStringLiteral("enabled-but-down")));
    QVERIFY(broken[1].hasCriticalIssue());
}

void TestRunitServiceEngine::readServiceScriptsAndSocklogLogs()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());

    const QString svDir = tmp.filePath(QStringLiteral("sv"));
    const QString svcDir = tmp.filePath(QStringLiteral("service"));
    const QString procDir = tmp.filePath(QStringLiteral("proc"));
    const QString sockDir = tmp.filePath(QStringLiteral("socklog"));

    QVERIFY(writeTextFile(svDir + QStringLiteral("/chronyd/run"),
                          QStringLiteral("#!/bin/sh\nexec chronyd -n -u chrony\n")));
    QVERIFY(writeTextFile(sockDir + QStringLiteral("/daemon/current"),
                          QStringLiteral("2026-12-30 daemon.info: unrelated line\n"
                                         "2026-12-30 daemon.info: chronyd[412]: Selected source 1.2.3.4\n"
                                         "2026-12-30 daemon.info: chronyd[412]: System clock wrong by 0.001s\n")));

    const QString runText = RunitServiceEngine::readServiceFile(
        svDir + QStringLiteral("/chronyd"), QStringLiteral("run"));
    QVERIFY(runText.contains(QStringLiteral("exec chronyd")));
    QVERIFY(RunitServiceEngine::readServiceFile(
                svDir + QStringLiteral("/chronyd"), QStringLiteral("../shadow"))
                .isEmpty());

    RunitServiceEngine engine(svDir, svcDir, procDir, sockDir);
    RunitServiceInfo svc;
    svc.name = QStringLiteral("chronyd");
    svc.svPath = svDir + QStringLiteral("/chronyd");
    svc.execCommand = QStringLiteral("chronyd -n -u chrony");

    const RunitLogResult logRes = engine.readServiceLogs(svc, 50);
    QVERIFY(logRes.success);
    QVERIFY(!logRes.permissionDenied);
    QCOMPARE(logRes.lines.size(), 2);
    QVERIFY(logRes.lines.first().contains(QStringLiteral("Selected source")));
}

void TestRunitServiceEngine::formattingAndCliPreview()
{
    QCOMPARE(RunitServiceEngine::formatUptime(-1), QStringLiteral("—"));
    QCOMPARE(RunitServiceEngine::formatUptime(42), QStringLiteral("42s"));
    QCOMPARE(RunitServiceEngine::formatUptime(125), QStringLiteral("2m 5s"));
    QCOMPARE(RunitServiceEngine::formatUptime(7320), QStringLiteral("2h 2m"));
    QCOMPARE(RunitServiceEngine::formatUptime(90000), QStringLiteral("1d 1h"));

    QCOMPARE(RunitServiceEngine::formatMemoryBytes(-1), QStringLiteral("—"));
    QCOMPARE(RunitServiceEngine::formatMemoryBytes(512), QStringLiteral("512 B"));
    QCOMPARE(RunitServiceEngine::formatMemoryBytes(2048), QStringLiteral("2.0 KB"));
    QCOMPARE(RunitServiceEngine::formatMemoryBytes(1536ll * 1024ll), QStringLiteral("1.5 MB"));

    QCOMPARE(RunitServiceEngine::buildCliPreview(RunitAction::Enable, QStringLiteral("chronyd")),
             QStringLiteral("sudo ln -s /etc/sv/chronyd /var/service/chronyd"));
    QCOMPARE(RunitServiceEngine::buildCliPreview(RunitAction::Disable, QStringLiteral("chronyd")),
             QStringLiteral("sudo rm -f /var/service/chronyd"));
    QCOMPARE(RunitServiceEngine::buildCliPreview(RunitAction::Restart, QStringLiteral("dbus")),
             QStringLiteral("sudo sv restart /var/service/dbus"));
    QCOMPARE(RunitServiceEngine::buildCliPreview(RunitAction::SetDownFlag, QStringLiteral("sshd")),
             QStringLiteral("sudo touch /etc/sv/sshd/down"));
}

QTEST_GUILESS_MAIN(TestRunitServiceEngine)

#include "tst_runitserviceengine.moc"
