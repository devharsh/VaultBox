//
//  lib.hpp
//  VaultBox
//
//  Created by Devharsh Trivedi on 2/6/22.
//

#ifndef lib_hpp
#define lib_hpp

#include <cryptopp/aes.h>
#include <cryptopp/chachapoly.h>
#include <cryptopp/cryptlib.h>
#include <cryptopp/files.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/hex.h>
#include <cryptopp/hmac.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/secblock.h>
#include <cryptopp/sha.h>

#include <stdio.h>
#include <unistd.h>

#include <iostream>
#include <string>
#include <cstdlib>
#include <vector>
#include <random>

#define redundancyFactor 3
#define bufferSize 10
#define maxAlerts (redundancyFactor * bufferSize)
#define delimiter '?'
#define TAG_SIZE 16
#define symSize (redundancyFactor * maxAlerts)

// Debug output. It prints the keys and the plain log lines, so it is off by default.
// To turn it on for a test, build every file with -DlogEnable=true.
#ifndef logEnable
#define logEnable false
#endif

struct vbSymbol {
    std::vector<int> indices;     // used while mixing, empty once the symbol is encrypted
    std::string data;
    unsigned long number = 0;     // position in the session, sent in the clear, part of every key of the message
};

// What the receiver found: failed checks, slots with nothing to read, and wrong sequence numbers.
struct vbReport {
    unsigned long rejected = 0;
    std::vector<unsigned long> missing;
    unsigned long sequence = 0;
};

unsigned int shuffleIndexes(std::vector<unsigned long>& indexes);

void sendVaultBox(CryptoPP::SecByteBlock ekey, CryptoPP::SecByteBlock iv, CryptoPP::SecByteBlock akey,
                  std::vector<std::string>& vaultBox, std::vector<unsigned long>& indices,
                  std::vector<vbSymbol>& symStore);

void DeriveKeyAndIV(const std::string& master, const std::string& salt, unsigned int iterations,
                    CryptoPP::SecByteBlock& ekey, unsigned long eksize,
                    CryptoPP::SecByteBlock& iv, unsigned long vsize,
                    CryptoPP::SecByteBlock& akey, unsigned long aksize);

std::string encryptAlert(CryptoPP::SecByteBlock ekey, CryptoPP::SecByteBlock iv,
                         CryptoPP::SecByteBlock akey, std::string pt_msg);

std::string encryptChaChaPoly(CryptoPP::SecByteBlock& key, CryptoPP::SecByteBlock& iv, std::string pt_msg);

std::string encryptAES_GCM_AEAD(CryptoPP::SecByteBlock& key, CryptoPP::SecByteBlock& iv, std::string const& pt_msg);

vbReport readVaultBox(CryptoPP::SecByteBlock& ekey, CryptoPP::SecByteBlock& iv, CryptoPP::SecByteBlock& akey,
                  std::vector<std::string>& vaultBox, std::vector<vbSymbol>& symStore);

std::string decryptAlert(CryptoPP::SecByteBlock ekey, CryptoPP::SecByteBlock iv,
                         CryptoPP::SecByteBlock akey, std::string pt_msg);

vbReport decryptVaultBox(CryptoPP::SecByteBlock ekey, CryptoPP::SecByteBlock iv, CryptoPP::SecByteBlock akey,
                     unsigned long idxCnt, unsigned long& prevSeq, std::string& prevAlert,
                     std::vector<std::string>& vaultBox, std::vector<unsigned long>& indexes,
                     std::vector<CryptoPP::SecByteBlock>& ekeyMaster,
                     std::vector<CryptoPP::SecByteBlock>& akeyMaster);

void PrintKeyAndIV(CryptoPP::SecByteBlock& ekey, CryptoPP::SecByteBlock& iv, CryptoPP::SecByteBlock& akey);

bool sequenceChecker(std::string recover, std::string& prevAlert, unsigned long& prevSeq);

bool identityChecker(std::string const& nextAlert, std::string const& prevAlert);

void decryptChaChaPoly(CryptoPP::SecByteBlock& key, CryptoPP::SecByteBlock& iv, unsigned long idxCnt,
                       std::vector<std::string>& vaultBox, std::vector<unsigned long>& indexes);

void decryptAES_GCM_AEAD(CryptoPP::SecByteBlock& key, CryptoPP::SecByteBlock& iv, unsigned long idxCnt,
                         std::vector<std::string>& vaultBox, std::vector<unsigned long>& indexes);

void forwardKeygen(CryptoPP::SecByteBlock genkey, CryptoPP::SecByteBlock& ekey, CryptoPP::SecByteBlock& akey);

void fisherYatesShuffle(std::vector<unsigned long>& indices);

std::string sessionKey(const std::string& key, const std::string& purpose);

std::vector<double> ideal_distribution(int n);

std::vector<double> robust_distribution(int n);

#endif /* lib_hpp */
