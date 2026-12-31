#include "uisound.h"

#include <QDir>
#include <QFile>
#include <QLibrary>
#include <QTemporaryDir>
#include <QtEndian>
#include <QtTest>

#include <cstring>

namespace
{
quint32 le32(const QByteArray &data, int offset)
{
    return qFromLittleEndian<quint32>(data.constData() + offset);
}

quint16 le16(const QByteArray &data, int offset)
{
    return qFromLittleEndian<quint16>(data.constData() + offset);
}

float sampleAt(const QByteArray &wav, int index)
{
    const quint32 bits = le32(wav, 44 + index * 4);
    float value;
    std::memcpy(&value, &bits, sizeof(value));
    return value;
}
} // namespace

class TestUiSound : public QObject
{
    Q_OBJECT

private slots:
    void testCueFileNames()
    {
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Question), QStringLiteral("dialog-question.oga"));
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Warning), QStringLiteral("dialog-warning.oga"));
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Error), QStringLiteral("dialog-error.oga"));
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Information), QStringLiteral("dialog-information.oga"));
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Message), QStringLiteral("message-new-instant.oga"));
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Success), QStringLiteral("completion-success.oga"));
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Failure), QStringLiteral("completion-fail.oga"));
        QCOMPARE(UiSound::cueFileName(UiSound::Cue::Login), QStringLiteral("desktop-login.oga"));
    }

    void testPrefersOceanOverFreedesktop()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString oceanDir = temp.filePath(QStringLiteral("sounds/ocean/stereo"));
        const QString freeDir = temp.filePath(QStringLiteral("sounds/freedesktop/stereo"));
        QVERIFY(QDir().mkpath(oceanDir));
        QVERIFY(QDir().mkpath(freeDir));

        const QString oceanFile = oceanDir + QStringLiteral("/dialog-question.oga");
        const QString freeFile = freeDir + QStringLiteral("/dialog-question.oga");
        for (const QString &path : {oceanFile, freeFile}) {
            QFile file(path);
            QVERIFY(file.open(QIODevice::WriteOnly));
            file.write("test");
        }

        QCOMPARE(UiSound::resolveSoundPath(QStringLiteral("dialog-question.oga"), {temp.path()}),
                 QFileInfo(oceanFile).absoluteFilePath());
    }

    void testFallsBackToFreedesktopAndRejectsMissing()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString freeDir = temp.filePath(QStringLiteral("sounds/freedesktop/stereo"));
        QVERIFY(QDir().mkpath(freeDir));
        const QString freeFile = freeDir + QStringLiteral("/nexoid-test.oga");
        {
            QFile file(freeFile);
            QVERIFY(file.open(QIODevice::WriteOnly));
            file.write("test");
        }

        QCOMPARE(UiSound::resolveSoundPath(QStringLiteral("nexoid-test.oga"), {temp.path()}),
                 QFileInfo(freeFile).absoluteFilePath());
        QVERIFY(UiSound::resolveSoundPath(QStringLiteral("nexoid-missing-sound.oga"), {temp.path()}).isEmpty());
        QVERIFY(UiSound::resolveSoundPath(QStringLiteral("../dialog-question.oga"), {temp.path()}).isEmpty());
    }

    void testLeadInWavLayout()
    {
        const QVector<float> samples = {0.25f, -0.25f, 0.5f, -0.5f}; // 2 stereo frames
        const QByteArray wav = UiSound::buildLeadInWav(samples, 2, 1000, 10); // 10 ms @1 kHz = 10 frames
        const int padSamples = 10 * 2;
        QCOMPARE(wav.size(), 44 + (padSamples + samples.size()) * 4);
        QCOMPARE(wav.left(4), QByteArray("RIFF"));
        QCOMPARE(wav.mid(8, 4), QByteArray("WAVE"));
        QCOMPARE(le16(wav, 20), quint16(3)); // IEEE float
        QCOMPARE(le16(wav, 22), quint16(2));
        QCOMPARE(le32(wav, 24), quint32(1000));
        QCOMPARE(le16(wav, 34), quint16(32));
        QCOMPARE(le32(wav, 40), quint32((padSamples + samples.size()) * 4));
        for (int i = 0; i < padSamples; ++i) {
            QCOMPARE(sampleAt(wav, i), 0.0f);
        }
        for (int i = 0; i < samples.size(); ++i) {
            QCOMPARE(sampleAt(wav, padSamples + i), samples.at(i));
        }
        QVERIFY(UiSound::buildLeadInWav(samples, 0, 1000, 10).isEmpty());
    }

    void testDefaultLeadInCoversPipeWireStartLoss()
    {
        // PipeWire was measured dropping up to 128 ms (6 x 1024-frame quanta) at stream start,
        // and waking a SUSPENDED sink for the first-launch login cue needs extra headroom.
        QVERIFY(UiSound::kLeadInMs >= 150);
        QVERIFY(UiSound::kLoginLeadInMs >= 200);
        QCOMPARE(UiSound::leadInMsFor(UiSound::Cue::Information), UiSound::kLeadInMs);
        QCOMPARE(UiSound::leadInMsFor(UiSound::Cue::Login), UiSound::kLoginLeadInMs);
    }

    void testResolveCueFallsBackToFreedesktopAlias()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString freeDir = temp.filePath(QStringLiteral("sounds/freedesktop/stereo"));
        QVERIFY(QDir().mkpath(freeDir));
        const QString svcLogin = freeDir + QStringLiteral("/service-login.oga");
        {
            QFile file(svcLogin);
            QVERIFY(file.open(QIODevice::WriteOnly));
            file.write("test");
        }

        // Passing only temp.path() may still find host /usr/share/sounds/ocean; verify alias mapping directly.
        QCOMPARE(UiSound::fallbackCueFileName(UiSound::Cue::Login), QStringLiteral("service-login.oga"));
        QCOMPARE(UiSound::fallbackCueFileName(UiSound::Cue::Question), QStringLiteral("window-question.oga"));
        QCOMPARE(UiSound::fallbackCueFileName(UiSound::Cue::Success), QStringLiteral("complete.oga"));
        QCOMPARE(UiSound::fallbackCueFileName(UiSound::Cue::Failure), QStringLiteral("dialog-error.oga"));
        QVERIFY(!UiSound::resolveCuePath(UiSound::Cue::Login, {temp.path()}).isEmpty());
    }

    void testPreparePaddedCueRoundTrip()
    {
        QLibrary sndfile(QStringLiteral("sndfile"), 1);
        if (!sndfile.load()) {
            QSKIP("libsndfile.so.1 not available");
        }

        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QVector<float> samples = {0.5f, -0.5f, 0.25f, -0.25f, 0.125f, -0.125f};
        const QString sourcePath = temp.filePath(QStringLiteral("cue.wav"));
        {
            QFile file(sourcePath);
            QVERIFY(file.open(QIODevice::WriteOnly));
            file.write(UiSound::buildLeadInWav(samples, 2, 48000, 0));
        }

        const QString cacheDir = temp.filePath(QStringLiteral("cache"));
        const QString padded = UiSound::preparePaddedCue(sourcePath, cacheDir, 20);
        QVERIFY(!padded.isEmpty());
        QCOMPARE(QFileInfo(padded).fileName(), QStringLiteral("cue-lead20ms.wav"));

        QFile out(padded);
        QVERIFY(out.open(QIODevice::ReadOnly));
        const QByteArray wav = out.readAll();
        const int padSamples = 48000 * 20 / 1000 * 2;
        QCOMPARE(wav.size(), 44 + (padSamples + samples.size()) * 4);
        QCOMPARE(sampleAt(wav, padSamples - 1), 0.0f);
        QCOMPARE(sampleAt(wav, padSamples), 0.5f);
        QCOMPARE(sampleAt(wav, padSamples + samples.size() - 1), -0.125f);

        // Second call reuses the cached file.
        QCOMPARE(UiSound::preparePaddedCue(sourcePath, cacheDir, 20), padded);
        QVERIFY(UiSound::preparePaddedCue(temp.filePath(QStringLiteral("missing.wav")), cacheDir).isEmpty());
    }

    void testMuteStateToggle()
    {
        QVERIFY(!UiSound::isMuted());
        UiSound::setMuted(true);
        QVERIFY(UiSound::isMuted());
        UiSound::play(UiSound::Cue::Information); // No-op while muted
        UiSound::setMuted(false);
        QVERIFY(!UiSound::isMuted());
    }
};

QTEST_MAIN(TestUiSound)
#include "tst_uisound.moc"
