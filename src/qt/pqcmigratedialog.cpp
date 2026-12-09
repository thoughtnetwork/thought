// Copyright (c) 2026 Thought LLC
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcmigratedialog.h"

#include "guiutil.h"
#include "optionsmodel.h"
#include "platformstyle.h"
#include "thoughtunits.h"
#include "walletmodel.h"
#include "walletmodeltransaction.h"

#include "base58.h"
#include "chainparams.h"
#include "crypto/pqc/pqc.h"
#include "spork.h"
#include "validation.h"
#include "wallet/coincontrol.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTextEdit>
#include <QVBoxLayout>

static const int MAX_PQC_SWEEP_INPUTS = 200;

PQCMigrateDialog::PQCMigrateDialog(const PlatformStyle *_platformStyle, QWidget *parent) :
    QDialog(parent),
    platformStyle(_platformStyle),
    model(0),
    currentLegacyAvail(0),
    currentLegacyUtxos(0),
    currentPqcAvail(0),
    currentPqcUtxos(0),
    currentLegacyLocked(0),
    pqcActive(false),
    seedRevealed(false)
{
    setWindowTitle(tr("Migrate Legacy Coins to Post-Quantum (P2PQH)"));
    setMinimumWidth(640);

    QVBoxLayout *mainLayout = new QVBoxLayout(this);

    // Header / Network status box
    QGroupBox *statusGroup = new QGroupBox(tr("Post-Quantum Network Status"), this);
    QVBoxLayout *statusLayout = new QVBoxLayout(statusGroup);
    statusBannerLabel = new QLabel(tr("Checking chain state..."), statusGroup);
    statusBannerLabel->setWordWrap(true);
    cutoffBannerLabel = new QLabel(tr("Snapshot cutoff (SPORK_26): Checking..."), statusGroup);
    cutoffBannerLabel->setWordWrap(true);
    statusLayout->addWidget(statusBannerLabel);
    statusLayout->addWidget(cutoffBannerLabel);
    mainLayout->addWidget(statusGroup);

    // Balances box
    QGroupBox *balanceGroup = new QGroupBox(tr("Wallet Balances"), this);
    QFormLayout *balanceForm = new QFormLayout(balanceGroup);
    legacyBalanceLabel = new QLabel(tr("..."), balanceGroup);
    lockedLegacyLabel = new QLabel(tr("..."), balanceGroup);
    pqcBalanceLabel = new QLabel(tr("..."), balanceGroup);
    balanceForm->addRow(tr("Spendable Legacy Balance:"), legacyBalanceLabel);
    balanceForm->addRow(tr("Locked Legacy Balance (e.g., Masternode Collateral):"), lockedLegacyLabel);
    balanceForm->addRow(tr("Migrated Post-Quantum (P2PQH) Balance:"), pqcBalanceLabel);
    mainLayout->addWidget(balanceGroup);

    // Step 1: PQ Master Seed Backup
    QGroupBox *seedGroup = new QGroupBox(tr("Step 1: Back Up Your 32-Byte Post-Quantum Master Seed"), this);
    QVBoxLayout *seedLayout = new QVBoxLayout(seedGroup);
    QLabel *seedInfo = new QLabel(
        tr("A single 32-byte deterministic master seed restores all of your Post-Quantum (SLH-DSA and ML-DSA) "
           "addresses and private keys. Back it up offline before migrating coins."),
        seedGroup);
    seedInfo->setWordWrap(true);
    seedLayout->addWidget(seedInfo);

    QHBoxLayout *seedRow = new QHBoxLayout();
    seedLineEdit = new QLineEdit(seedGroup);
    seedLineEdit->setReadOnly(true);
    seedLineEdit->setPlaceholderText(tr("Click 'Reveal PQ Master Seed' to view your 64-character hex seed"));
    seedLineEdit->setFont(GUIUtil::fixedPitchFont());
    revealSeedButton = new QPushButton(tr("Reveal PQ Master Seed"), seedGroup);
    copySeedButton = new QPushButton(tr("Copy Seed"), seedGroup);
    copySeedButton->setEnabled(false);
    seedRow->addWidget(seedLineEdit, 1);
    seedRow->addWidget(revealSeedButton);
    seedRow->addWidget(copySeedButton);
    seedLayout->addLayout(seedRow);

    backupAckCheckBox = new QCheckBox(
        tr("I have securely backed up my 32-byte PQ master seed offline."),
        seedGroup);
    seedLayout->addWidget(backupAckCheckBox);
    mainLayout->addWidget(seedGroup);

    // Step 2: Destination P2PQH address
    QGroupBox *destGroup = new QGroupBox(tr("Step 2: Choose Destination Post-Quantum Address (P2PQH)"), this);
    QVBoxLayout *destLayout = new QVBoxLayout(destGroup);

    QHBoxLayout *schemeRow = new QHBoxLayout();
    QLabel *schemeLabel = new QLabel(tr("Signature Scheme:"), destGroup);
    schemeComboBox = new QComboBox(destGroup);
    schemeComboBox->addItem(tr("SLH-DSA-SHA2-128s (Recommended Default - FIPS 205)"), QVariant(static_cast<int>(pqc::SCHEME_SLH_DSA_SHA2_128S)));
    schemeComboBox->addItem(tr("ML-DSA-65 (Compact / Fast - FIPS 204)"), QVariant(static_cast<int>(pqc::SCHEME_ML_DSA_65)));
    generateAddrButton = new QPushButton(tr("Generate New PQC Address"), destGroup);
    schemeRow->addWidget(schemeLabel);
    schemeRow->addWidget(schemeComboBox, 1);
    schemeRow->addWidget(generateAddrButton);
    destLayout->addLayout(schemeRow);

    QHBoxLayout *addrRow = new QHBoxLayout();
    destAddressEdit = new QLineEdit(destGroup);
    destAddressEdit->setPlaceholderText(tr("Leave blank to auto-generate, or paste a valid Bech32m P2PQH address (tht1...)"));
    destAddressEdit->setFont(GUIUtil::fixedPitchFont());
    copyAddrButton = new QPushButton(tr("Copy Address"), destGroup);
    addrRow->addWidget(destAddressEdit, 1);
    addrRow->addWidget(copyAddrButton);
    destLayout->addLayout(addrRow);
    mainLayout->addWidget(destGroup);

    // Step 3: Execute sweep + status log
    QGroupBox *actionGroup = new QGroupBox(tr("Step 3: Migrate Legacy UTXOs to P2PQH"), this);
    QVBoxLayout *actionLayout = new QVBoxLayout(actionGroup);
    QLabel *sweepNote = new QLabel(
        tr("Sweeps unlocked spendable legacy UTXOs (up to %1 inputs per transaction) into your P2PQH address. "
           "Locked outputs (such as Masternode collateral) and existing P2PQH outputs are never touched.")
            .arg(MAX_PQC_SWEEP_INPUTS),
        actionGroup);
    sweepNote->setWordWrap(true);
    actionLayout->addWidget(sweepNote);

    resultTextEdit = new QTextEdit(actionGroup);
    resultTextEdit->setReadOnly(true);
    resultTextEdit->setMaximumHeight(90);
    resultTextEdit->setPlaceholderText(tr("Migration transaction details will appear here."));
    actionLayout->addWidget(resultTextEdit);

    QHBoxLayout *buttonRow = new QHBoxLayout();
    refreshButton = new QPushButton(tr("Refresh"), this);
    sweepButton = new QPushButton(tr("Sweep Legacy Coins to PQC"), this);
    QPushButton *closeButton = new QPushButton(tr("Close"), this);
    buttonRow->addWidget(refreshButton);
    buttonRow->addStretch();
    buttonRow->addWidget(sweepButton);
    buttonRow->addWidget(closeButton);
    actionLayout->addLayout(buttonRow);
    mainLayout->addWidget(actionGroup);

    connect(revealSeedButton, SIGNAL(clicked()), this, SLOT(onRevealSeedClicked()));
    connect(copySeedButton, SIGNAL(clicked()), this, SLOT(onCopySeedClicked()));
    connect(backupAckCheckBox, SIGNAL(toggled(bool)), this, SLOT(onBackupAckToggled(bool)));
    connect(generateAddrButton, SIGNAL(clicked()), this, SLOT(onGenerateAddressClicked()));
    connect(copyAddrButton, SIGNAL(clicked()), this, SLOT(onCopyAddressClicked()));
    connect(refreshButton, SIGNAL(clicked()), this, SLOT(refreshState()));
    connect(sweepButton, SIGNAL(clicked()), this, SLOT(onSweepClicked()));
    connect(closeButton, SIGNAL(clicked()), this, SLOT(close()));

    updateActionStates();
}

PQCMigrateDialog::~PQCMigrateDialog()
{
    clearSeedDisplay();
}

void PQCMigrateDialog::closeEvent(QCloseEvent *event)
{
    clearSeedDisplay();
    QDialog::closeEvent(event);
}

void PQCMigrateDialog::clearSeedDisplay()
{
    if (seedLineEdit) {
        seedLineEdit->clear();
    }
    seedRevealed = false;
    if (revealSeedButton) {
        revealSeedButton->setText(tr("Reveal PQ Master Seed"));
    }
    if (copySeedButton) {
        copySeedButton->setEnabled(false);
    }
}

void PQCMigrateDialog::setModel(WalletModel *_model)
{
    this->model = _model;
    if (model) {
        connect(model, SIGNAL(balanceChanged(CAmount,CAmount,CAmount,CAmount,CAmount,CAmount,CAmount)),
                this, SLOT(refreshState()));
        refreshState();
    }
}

void PQCMigrateDialog::refreshState()
{
    int tipHeight = 0;
    int pqcHeight = INT_MAX;
    int cutoffHeight = INT_MAX;
    bool windowOpen = false;
    bool windowClosed = false;

    {
        LOCK(cs_main);
        if (chainActive.Tip()) {
            tipHeight = chainActive.Height();
        }
        pqcHeight = GetPQCActivationHeight(Params().GetConsensus());
        cutoffHeight = GetPQCCutoffHeight(Params().GetConsensus());
        windowOpen = IsPQCConversionOpen(tipHeight + 1, Params().GetConsensus());
        windowClosed = (cutoffHeight != INT_MAX && (tipHeight + 1) >= cutoffHeight);
    }

    pqcActive = windowOpen;

    if (windowOpen) {
        statusBannerLabel->setText(
            tr("<b>Status:</b> Post-Quantum (P2PQH) conversion window is <b>OPEN</b> (chain height %1, activation height %2).")
                .arg(tipHeight)
                .arg(pqcHeight));
    } else if (windowClosed) {
        statusBannerLabel->setText(
            tr("<b>Status:</b> Post-Quantum (P2PQH) conversion window is <b>CLOSED</b> (cutoff block %1 reached; current height %2).")
                .arg(cutoffHeight)
                .arg(tipHeight));
    } else if (pqcHeight != INT_MAX) {
        statusBannerLabel->setText(
            tr("<b>Status:</b> Post-Quantum (P2PQH) activates at block <b>%1</b> (current height %2; %3 blocks remaining).")
                .arg(pqcHeight)
                .arg(tipHeight)
                .arg(pqcHeight - tipHeight));
    } else {
        statusBannerLabel->setText(
            tr("<b>Status:</b> Post-Quantum (P2PQH) activation is pending (current height %1; awaiting SPORK_25).")
                .arg(tipHeight));
    }

    if (cutoffHeight == INT_MAX) {
        cutoffBannerLabel->setText(tr("<b>Conversion Cutoff (SPORK_26):</b> Disabled (window remains open until SPORK_26 is enabled)."));
    } else if (windowClosed) {
        cutoffBannerLabel->setText(
            tr("<b>Conversion Cutoff (SPORK_26):</b> <b>CLOSED</b> at block %1 (new legacy-to-PQC conversions are disabled).")
                .arg(cutoffHeight));
    } else {
        int blocksRem = cutoffHeight - tipHeight;
        cutoffBannerLabel->setText(
            tr("<b>Conversion Cutoff (SPORK_26):</b> Closes at block <b>%1</b> (%2 blocks remaining).")
                .arg(cutoffHeight)
                .arg(blocksRem));
    }

    if (model && model->getOptionsModel()) {
        int unit = model->getOptionsModel()->getDisplayUnit();
        model->getPQCBalances(currentLegacyAvail, currentLegacyUtxos, currentPqcAvail, currentPqcUtxos, currentLegacyLocked);

        legacyBalanceLabel->setText(
            tr("<b>%1</b> (%2 spendable UTXOs)")
                .arg(ThoughtUnits::formatWithUnit(unit, currentLegacyAvail))
                .arg(currentLegacyUtxos));
        lockedLegacyLabel->setText(ThoughtUnits::formatWithUnit(unit, currentLegacyLocked));
        pqcBalanceLabel->setText(
            tr("<b>%1</b> (%2 UTXOs)")
                .arg(ThoughtUnits::formatWithUnit(unit, currentPqcAvail))
                .arg(currentPqcUtxos));
    }

    updateActionStates();
}

void PQCMigrateDialog::updateActionStates()
{
    bool hasModel = (model != nullptr);
    revealSeedButton->setEnabled(hasModel);
    generateAddrButton->setEnabled(hasModel);
    sweepButton->setEnabled(hasModel && pqcActive && currentLegacyAvail > 0 && backupAckCheckBox->isChecked());
}

void PQCMigrateDialog::onBackupAckToggled(bool /*checked*/)
{
    updateActionStates();
}

void PQCMigrateDialog::onRevealSeedClicked()
{
    if (!model)
        return;

    if (seedRevealed) {
        clearSeedDisplay();
        return;
    }

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) {
        return;
    }

    QString hexSeed;
    uint32_t nextSlh = 0;
    uint32_t nextMl = 0;
    QString err;
    if (!model->getPQMasterSeedHex(hexSeed, nextSlh, nextMl, err)) {
        QMessageBox::warning(this, tr("PQ Master Seed Error"), err);
        return;
    }

    seedLineEdit->setText(hexSeed);
    seedRevealed = true;
    revealSeedButton->setText(tr("Hide Seed"));
    copySeedButton->setEnabled(true);
    resultTextEdit->setPlainText(
        tr("PQ Master Seed loaded (derived external counters: SLH-DSA=%1, ML-DSA=%2).\n"
           "Store this 64-character hex string securely offline.")
            .arg(nextSlh)
            .arg(nextMl));
}

void PQCMigrateDialog::onCopySeedClicked()
{
    if (!seedRevealed || seedLineEdit->text().isEmpty())
        return;
    QApplication::clipboard()->setText(seedLineEdit->text());
    resultTextEdit->append(tr("PQ master seed copied to clipboard. Clear your clipboard after saving it offline."));
}

void PQCMigrateDialog::onGenerateAddressClicked()
{
    if (!model)
        return;

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) {
        return;
    }

    uint8_t schemeId = static_cast<uint8_t>(schemeComboBox->currentData().toInt());
    QString newAddr;
    QString err;
    if (!model->getNewPQAddress(schemeId, tr("PQC Migration"), newAddr, err)) {
        QMessageBox::warning(this, tr("Address Generation Error"), err);
        return;
    }

    destAddressEdit->setText(newAddr);
    resultTextEdit->setPlainText(tr("Generated new %1 address:\n%2")
                                     .arg(QString::fromStdString(pqc::SchemeName(schemeId)))
                                     .arg(newAddr));
}

void PQCMigrateDialog::onCopyAddressClicked()
{
    QString addr = destAddressEdit->text().trimmed();
    if (addr.isEmpty())
        return;
    QApplication::clipboard()->setText(addr);
}

void PQCMigrateDialog::onSweepClicked()
{
    if (!model || !model->getOptionsModel())
        return;

    if (!pqcActive) {
        QMessageBox::warning(this, tr("PQC Not Yet Active"),
                             tr("Post-Quantum outputs cannot be created until PQC activation is reached."));
        return;
    }

    if (!backupAckCheckBox->isChecked()) {
        QMessageBox::warning(this, tr("Backup Required"),
                             tr("Please reveal and back up your 32-byte PQ master seed offline before migrating."));
        return;
    }

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid()) {
        return;
    }

    QString destAddr = destAddressEdit->text().trimmed();
    if (destAddr.isEmpty()) {
        uint8_t schemeId = static_cast<uint8_t>(schemeComboBox->currentData().toInt());
        QString err;
        if (!model->getNewPQAddress(schemeId, tr("PQC Migration"), destAddr, err)) {
            QMessageBox::warning(this, tr("Address Generation Error"), err);
            return;
        }
        destAddressEdit->setText(destAddr);
    }

    // Strictly verify the destination is a valid P2PQH address (never sweep into a legacy address)
    CThoughtAddress parsedAddr(destAddr.toStdString());
    CTxDestination dest = parsedAddr.Get();
    if (!parsedAddr.IsValid() || boost::get<CPQKeyID>(&dest) == nullptr) {
        QMessageBox::warning(this, tr("Invalid Destination Address"),
                             tr("Destination must be a valid Bech32m Post-Quantum (P2PQH) address for this network."));
        return;
    }

    CCoinControl coinControl;
    coinControl.fUsePrivateSend = false;
    coinControl.fUseInstantSend = false;
    coinControl.fAllowOtherInputs = false;
    coinControl.fRequireAllInputs = true;

    CAmount selectedTotal = 0;
    int selectedCount = 0;
    int totalLegacyCount = 0;
    model->collectLegacyCoins(coinControl, selectedTotal, selectedCount, totalLegacyCount, MAX_PQC_SWEEP_INPUTS);

    if (selectedCount == 0 || selectedTotal <= 0) {
        QMessageBox::information(this, tr("No Spendable Legacy Coins"),
                                 tr("There are no confirmed, unlocked legacy UTXOs available to migrate."));
        refreshState();
        return;
    }

    SendCoinsRecipient rcp;
    rcp.address = destAddr;
    rcp.label = tr("PQC Migration");
    rcp.amount = selectedTotal;
    rcp.fSubtractFeeFromAmount = true;
    rcp.fUseInstantSend = false;
    rcp.inputType = ALL_COINS;

    QList<SendCoinsRecipient> recipients;
    recipients.append(rcp);
    WalletModelTransaction currentTransaction(recipients);

    WalletModel::SendCoinsReturn prepareStatus = model->prepareTransaction(currentTransaction, &coinControl);
    if (prepareStatus.status != WalletModel::OK) {
        QMessageBox::warning(this, tr("Migration Preparation Failed"),
                             tr("Could not prepare migration transaction (code %1). %2")
                                 .arg(static_cast<int>(prepareStatus.status))
                                 .arg(prepareStatus.reasonCommitFailed));
        return;
    }

    int unit = model->getOptionsModel()->getDisplayUnit();
    CAmount txFee = currentTransaction.getTransactionFee();
    CAmount netReceived = selectedTotal - txFee;

    QString batchNote;
    if (totalLegacyCount > selectedCount) {
        batchNote = tr("\nBatching %1 of %2 legacy UTXOs in this transaction. Click 'Sweep Legacy Coins to PQC' again after this completes to migrate the remaining UTXOs.")
                        .arg(selectedCount)
                        .arg(totalLegacyCount);
    }

    QString question = tr("Confirm Post-Quantum Migration Sweep?\n\n"
                          "Legacy UTXOs selected: %1\n"
                          "Total legacy input: %2\n"
                          "Network fee: %3\n"
                          "Net P2PQH received: %4\n\n"
                          "Destination P2PQH address:\n%5%6")
                           .arg(selectedCount)
                           .arg(ThoughtUnits::formatWithUnit(unit, selectedTotal))
                           .arg(ThoughtUnits::formatWithUnit(unit, txFee))
                           .arg(ThoughtUnits::formatWithUnit(unit, netReceived))
                           .arg(destAddr)
                           .arg(batchNote);

    QMessageBox::StandardButton reply = QMessageBox::question(
        this, tr("Confirm PQC Migration"), question,
        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
    if (reply != QMessageBox::Yes) {
        return;
    }

    WalletModel::SendCoinsReturn sendStatus = model->sendCoins(currentTransaction);
    if (sendStatus.status != WalletModel::OK) {
        QMessageBox::critical(this, tr("Migration Broadcast Failed"),
                              tr("Failed to commit migration transaction (code %1): %2")
                                  .arg(static_cast<int>(sendStatus.status))
                                  .arg(sendStatus.reasonCommitFailed));
        return;
    }

    QString txid = QString::fromStdString(currentTransaction.getTransaction()->GetHash().GetHex());
    resultTextEdit->setPlainText(
        tr("Migration transaction broadcast successfully!\n"
           "TXID: %1\n"
           "Migrated %2 (%3 legacy UTXOs) -> %4")
            .arg(txid)
            .arg(ThoughtUnits::formatWithUnit(unit, netReceived))
            .arg(selectedCount)
            .arg(destAddr));

    refreshState();
}
