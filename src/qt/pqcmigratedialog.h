// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef THOUGHT_QT_PQCMIGRATEDIALOG_H
#define THOUGHT_QT_PQCMIGRATEDIALOG_H

#include "amount.h"

#include <QDialog>

class PlatformStyle;
class WalletModel;

QT_BEGIN_NAMESPACE
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTextEdit;
QT_END_NAMESPACE

/** Dialog for backing up the PQC master seed and migrating legacy UTXOs to P2PQH. */
class PQCMigrateDialog : public QDialog
{
    Q_OBJECT

public:
    explicit PQCMigrateDialog(const PlatformStyle *platformStyle, QWidget *parent = 0);
    ~PQCMigrateDialog();

    void setModel(WalletModel *model);

protected:
    void closeEvent(QCloseEvent *event) override;

private:
    const PlatformStyle *platformStyle;
    WalletModel *model;

    QLabel *statusBannerLabel;
    QLabel *cutoffBannerLabel;
    QLabel *legacyBalanceLabel;
    QLabel *lockedLegacyLabel;
    QLabel *pqcBalanceLabel;

    QLineEdit *seedLineEdit;
    QPushButton *revealSeedButton;
    QPushButton *copySeedButton;
    QCheckBox *backupAckCheckBox;

    QComboBox *schemeComboBox;
    QLineEdit *destAddressEdit;
    QPushButton *generateAddrButton;
    QPushButton *copyAddrButton;

    QPushButton *refreshButton;
    QPushButton *sweepButton;
    QTextEdit *resultTextEdit;

    CAmount currentLegacyAvail;
    int currentLegacyUtxos;
    CAmount currentPqcAvail;
    int currentPqcUtxos;
    CAmount currentLegacyLocked;
    bool pqcActive;
    bool seedRevealed;

    void clearSeedDisplay();
    void updateActionStates();

private Q_SLOTS:
    void refreshState();
    void onRevealSeedClicked();
    void onCopySeedClicked();
    void onGenerateAddressClicked();
    void onCopyAddressClicked();
    void onBackupAckToggled(bool checked);
    void onSweepClicked();
};

#endif // THOUGHT_QT_PQCMIGRATEDIALOG_H
