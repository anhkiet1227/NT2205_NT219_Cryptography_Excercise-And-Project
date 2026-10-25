#include "aes_service.hpp"
#include "crypto_types.hpp"

#include <openssl/rand.h>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>
#include <QWidget>

#include <fstream>
#include <sstream>
#include <stdexcept>

using aeslab::Bytes;

namespace {
Bytes random_bytes(std::size_t n) {
    Bytes b(n);
    if (n && RAND_bytes(b.data(), static_cast<int>(n)) != 1) throw std::runtime_error("RAND_bytes failed");
    return b;
}

Bytes read_file(const QString& p) {
    std::ifstream f(p.toStdString(),std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open input file");
    return Bytes(std::istreambuf_iterator<char>(f),{});
}

void write_file(const QString& p,const Bytes& b) {
    std::ofstream f(p.toStdString(),std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open output file");
    f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));
}

class ByteField : public QWidget {
public:
    QComboBox* type{}; QLineEdit* value{}; QPushButton* browse{}; QPushButton* random{};
    explicit ByteField(bool randomEnabled=false,QWidget* parent=nullptr):QWidget(parent) {
        auto* l=new QHBoxLayout(this); l->setContentsMargins(0,0,0,0);
        type=new QComboBox; type->addItems({"Text","Hex","Raw file"}); l->addWidget(type);
        value=new QLineEdit; l->addWidget(value,1);
        browse=new QPushButton("Browse"); l->addWidget(browse);
        random=new QPushButton("Random"); random->setVisible(randomEnabled); l->addWidget(random);
        connect(type,&QComboBox::currentTextChanged,this,[this](const QString& s){browse->setEnabled(s=="Raw file");});
        browse->setEnabled(false);
        connect(browse,&QPushButton::clicked,this,[this]{ auto p=QFileDialog::getOpenFileName(this,"Select file"); if(!p.isEmpty()){type->setCurrentText("Raw file"); value->setText(p);} });
    }
    Bytes bytes(const char* label,bool allowEmpty=true) const {
        QString s=value->text();
        if (s.isEmpty() && allowEmpty) return {};
        if (type->currentText()=="Raw file") return read_file(s);
        if (type->currentText()=="Hex") return aeslab::hexToBytes(s.toStdString());
        QByteArray u=s.toUtf8(); return Bytes(reinterpret_cast<const uint8_t*>(u.constData()),reinterpret_cast<const uint8_t*>(u.constData())+u.size());
    }
    void setHex(const Bytes& b){ type->setCurrentText("Hex"); value->setText(QString::fromStdString(aeslab::bytesToHex(b))); }
    void clear(){value->clear();}
};

class Window: public QMainWindow {
public:
    QComboBox *mode,*op,*keySize,*xtsSize,*segment,*tagLen,*nonceLen;
    QCheckBox* prefix;
    ByteField *key,*xtsKey,*iv,*nonce,*tweak,*input,*aad;
    QLineEdit* outputPath;
    QLabel* note;
    QPlainTextEdit* log;

    Window(){
        setWindowTitle("AES All-Modes C++/Qt6 Demonstrator"); resize(1100,850);
        auto* c=new QWidget; setCentralWidget(c); auto* root=new QVBoxLayout(c);
        auto* title=new QLabel("AES Modern Symmetric Cipher Demonstrator — C++"); title->setStyleSheet("font-size:20px;font-weight:600"); title->setAlignment(Qt::AlignCenter); root->addWidget(title);
        auto* top=new QHBoxLayout; mode=new QComboBox; mode->addItems({"ECB","CBC","CFB","OFB","CTR","GCM","GMAC","CCM","GCM-SIV","XTS","KW","KWP"});
        op=new QComboBox; top->addWidget(new QLabel("Mode:")); top->addWidget(mode); top->addSpacing(16); top->addWidget(new QLabel("Operation:")); top->addWidget(op); top->addStretch(); root->addLayout(top);
        note=new QLabel; note->setWordWrap(true); note->setStyleSheet("padding:6px;border:1px solid #8aa4bd;background:#f5f9fc"); root->addWidget(note);
        auto* box=new QGroupBox("Inputs"); auto* form=new QFormLayout(box); root->addWidget(box,1);
        key=new ByteField(true); keySize=new QComboBox; keySize->addItems({"16","24","32"}); auto* kw=new QWidget; auto* kl=new QHBoxLayout(kw); kl->setContentsMargins(0,0,0,0); kl->addWidget(key,1); kl->addWidget(keySize); form->addRow("AES key / KEK:",kw);
        xtsKey=new ByteField(true); xtsSize=new QComboBox; xtsSize->addItems({"32","64"}); auto* xw=new QWidget; auto* xl=new QHBoxLayout(xw); xl->setContentsMargins(0,0,0,0); xl->addWidget(xtsKey,1); xl->addWidget(xtsSize); form->addRow("XTS key:",xw);
        iv=new ByteField(true); nonce=new ByteField(true); tweak=new ByteField(true); input=new ByteField(false); aad=new ByteField(false);
        form->addRow("IV / counter:",iv); form->addRow("Nonce:",nonce); form->addRow("XTS tweak:",tweak); form->addRow("Input:",input); form->addRow("AAD / authenticated data:",aad);
        prefix=new QCheckBox("Input contains IV/nonce prefix"); prefix->setChecked(true); form->addRow("Token format:",prefix);
        segment=new QComboBox; for(int n=8;n<=128;n+=8) segment->addItem(QString::number(n)); segment->setCurrentText("128"); form->addRow("CFB segment bits:",segment);
        tagLen=new QComboBox; for(int n: {4,6,8,10,12,14,16}) tagLen->addItem(QString::number(n)); tagLen->setCurrentText("16"); form->addRow("CCM tag bytes:",tagLen);
        nonceLen=new QComboBox; for(int n=7;n<=13;++n) nonceLen->addItem(QString::number(n)); nonceLen->setCurrentText("13"); form->addRow("CCM prefix nonce bytes:",nonceLen);
        auto* outw=new QWidget; auto* ol=new QHBoxLayout(outw); ol->setContentsMargins(0,0,0,0); outputPath=new QLineEdit; auto* ob=new QPushButton("Save As..."); ol->addWidget(outputPath,1); ol->addWidget(ob); form->addRow("Output file (raw):",outw);
        connect(ob,&QPushButton::clicked,this,[this]{auto p=QFileDialog::getSaveFileName(this,"Output file"); if(!p.isEmpty()) outputPath->setText(p);});
        auto* acts=new QHBoxLayout; auto* run=new QPushButton("Run"); auto* rk=new QPushButton("Show Key Expansion"); auto* clear=new QPushButton("Clear"); acts->addWidget(run); acts->addWidget(rk); acts->addWidget(clear); root->addLayout(acts);
        log=new QPlainTextEdit; log->setReadOnly(true); log->setMinimumHeight(220); root->addWidget(log);
        connect(mode,&QComboBox::currentTextChanged,this,[this]{refresh();}); connect(op,&QComboBox::currentTextChanged,this,[this]{refresh();}); connect(prefix,&QCheckBox::toggled,this,[this]{refresh();});
        connect(run,&QPushButton::clicked,this,[this]{runOp();}); connect(rk,&QPushButton::clicked,this,[this]{showKeys();}); connect(clear,&QPushButton::clicked,this,[this]{for(auto* f:{key,xtsKey,iv,nonce,tweak,input,aad})f->clear(); log->clear();});
        connect(key->random,&QPushButton::clicked,this,[this]{key->setHex(random_bytes(keySize->currentText().toInt()));});
        connect(xtsKey->random,&QPushButton::clicked,this,[this]{xtsKey->setHex(random_bytes(xtsSize->currentText().toInt()));});
        connect(iv->random,&QPushButton::clicked,this,[this]{iv->setHex(random_bytes(16));});
        connect(tweak->random,&QPushButton::clicked,this,[this]{tweak->setHex(random_bytes(16));});
        connect(nonce->random,&QPushButton::clicked,this,[this]{nonce->setHex(random_bytes(mode->currentText()=="CCM"?nonceLen->currentText().toInt():12));});
        rebuildOps();
    }
    void rebuildOps(){ op->clear(); QString m=mode->currentText(); if(m=="GMAC")op->addItems({"Generate","Verify"}); else if(m=="KW"||m=="KWP")op->addItems({"Wrap","Unwrap"}); else op->addItems({"Encrypt","Decrypt"}); refresh(); }
    void refresh(){
        QString m=mode->currentText(); if(op->count()==0) return; bool dec=(op->currentText()=="Decrypt"||op->currentText()=="Verify"||op->currentText()=="Unwrap");
        note->setText(QString::fromStdString(aeslab::mode_note(m.toStdString())));
        xtsKey->setVisible(m=="XTS"); key->setVisible(m!="XTS"); iv->setVisible(m=="CBC"||m=="CFB"||m=="OFB"||m=="CTR"); nonce->setVisible(m=="GCM"||m=="GMAC"||m=="CCM"||m=="GCM-SIV"); tweak->setVisible(m=="XTS"); aad->setVisible(m=="GCM"||m=="GMAC"||m=="CCM"||m=="GCM-SIV"); prefix->setVisible(dec&&(m=="CBC"||m=="CFB"||m=="OFB"||m=="CTR"||m=="GCM"||m=="GMAC"||m=="CCM"||m=="GCM-SIV"));
        iv->setEnabled(!(dec&&prefix->isChecked())); nonce->setEnabled(!(dec&&prefix->isChecked())); segment->setVisible(m=="CFB"); tagLen->setVisible(m=="CCM"); nonceLen->setVisible(dec&&m=="CCM"&&prefix->isChecked());
    }
    void runOp(){
        try{
            aeslab::AESRequest r; r.mode=mode->currentText().toStdString(); r.operation=op->currentText().toStdString(); r.has_prefix=prefix->isChecked(); r.segment_size=segment->currentText().toInt(); r.tag_length=tagLen->currentText().toInt(); r.nonce_length=nonceLen->currentText().toInt();
            if(r.mode=="XTS") r.xts_key=xtsKey->bytes("xts",false); else r.key=key->bytes("key",false);
            r.input=input->bytes("input",true); r.iv=iv->bytes("iv",true); r.nonce=nonce->bytes("nonce",true); r.tweak=tweak->bytes("tweak",true); r.aad=aad->bytes("aad",true);
            auto res=aeslab::execute(r); std::ostringstream ss; ss<<"Mode: "<<res.mode<<"\nOperation: "<<res.operation<<"\n"<<res.note<<"\n\nLength: "<<res.output.size()<<" bytes\nHex: "<<aeslab::bytesToHex(res.output)<<"\n"; log->setPlainText(QString::fromStdString(ss.str()));
            if(!outputPath->text().isEmpty()) write_file(outputPath->text(),res.output);
        }catch(const std::exception& e){QMessageBox::critical(this,"AES operation failed",e.what());}
    }
    void showKeys(){try{auto b=key->bytes("key",false); auto v=aeslab::key_expansion_hex(b); QString s; for(int i=0;i<(int)v.size();++i)s+=QString("round %1: %2\n").arg(i,2,10,QChar('0')).arg(QString::fromStdString(v[i])); log->setPlainText(s);}catch(const std::exception& e){QMessageBox::critical(this,"Key expansion",e.what());}}
};
}

int main(int argc,char** argv){QApplication app(argc,argv); Window w; QObject::connect(w.mode,&QComboBox::currentTextChanged,&w,[&w]{w.rebuildOps();}); w.show(); return app.exec();}
