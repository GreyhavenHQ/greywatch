#include "sekey_darwin.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

static char *cferr(CFErrorRef e, const char *fallback) {
    if (!e) {
        return strdup(fallback);
    }
    CFStringRef desc = CFErrorCopyDescription(e);
    CFIndex max = CFStringGetMaximumSizeForEncoding(CFStringGetLength(desc), kCFStringEncodingUTF8) + 1;
    char *buf = malloc(max);
    if (buf) {
        CFStringGetCString(desc, buf, max, kCFStringEncodingUTF8);
    }
    CFRelease(desc);
    return buf ? buf : strdup(fallback);
}

// Returns the matching SecKeyRef (caller releases) or NULL.
static SecKeyRef load_key(const char *tag, const char *access_group) {
    CFMutableDictionaryRef q = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(q, kSecClass, kSecClassKey);
    CFDictionarySetValue(q, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDataRef tagData = CFDataCreate(NULL, (const uint8_t *)tag, (CFIndex)strlen(tag));
    CFDictionarySetValue(q, kSecAttrApplicationTag, tagData);
    CFRelease(tagData);
    if (access_group && access_group[0]) {
        CFStringRef ag = CFStringCreateWithCString(NULL, access_group, kCFStringEncodingUTF8);
        CFDictionarySetValue(q, kSecAttrAccessGroup, ag);
        CFRelease(ag);
    }
    CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);

    SecKeyRef key = NULL;
    OSStatus st = SecItemCopyMatching(q, (CFTypeRef *)&key);
    CFRelease(q);
    return (st == errSecSuccess) ? key : NULL;
}

static int export_pub(SecKeyRef priv, uint8_t **pub, int *pub_len, char **err) {
    SecKeyRef pubKey = SecKeyCopyPublicKey(priv);
    if (!pubKey) {
        *err = strdup("SecKeyCopyPublicKey failed");
        return 1;
    }
    CFErrorRef e = NULL;
    CFDataRef d = SecKeyCopyExternalRepresentation(pubKey, &e);
    CFRelease(pubKey);
    if (!d) {
        *err = cferr(e, "SecKeyCopyExternalRepresentation failed");
        if (e) CFRelease(e);
        return 1;
    }
    CFIndex n = CFDataGetLength(d);
    *pub = malloc((size_t)n);
    memcpy(*pub, CFDataGetBytePtr(d), (size_t)n);
    *pub_len = (int)n;
    CFRelease(d);
    return 0;
}

int gw_sekey_ensure(const char *tag, const char *access_group,
                    uint8_t **pub, int *pub_len, char **err) {
    *err = NULL;

    SecKeyRef existing = load_key(tag, access_group);
    if (existing) {
        int rc = export_pub(existing, pub, pub_len, err);
        CFRelease(existing);
        return rc;
    }

    SecAccessControlRef ac = SecAccessControlCreateWithFlags(
        NULL, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        kSecAccessControlPrivateKeyUsage, NULL);
    if (!ac) {
        *err = strdup("SecAccessControlCreateWithFlags failed");
        return 1;
    }

    CFMutableDictionaryRef priv = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(priv, kSecAttrIsPermanent, kCFBooleanTrue);
    CFDataRef tagData = CFDataCreate(NULL, (const uint8_t *)tag, (CFIndex)strlen(tag));
    CFDictionarySetValue(priv, kSecAttrApplicationTag, tagData);
    CFRelease(tagData);
    CFDictionarySetValue(priv, kSecAttrAccessControl, ac);
    if (access_group && access_group[0]) {
        CFStringRef ag = CFStringCreateWithCString(NULL, access_group, kCFStringEncodingUTF8);
        CFDictionarySetValue(priv, kSecAttrAccessGroup, ag);
        CFRelease(ag);
    }

    CFMutableDictionaryRef attrs = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    int bits = 256;
    CFNumberRef bitsNum = CFNumberCreate(NULL, kCFNumberIntType, &bits);
    CFDictionarySetValue(attrs, kSecAttrKeySizeInBits, bitsNum);
    CFRelease(bitsNum);
    CFDictionarySetValue(attrs, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
    CFDictionarySetValue(attrs, kSecPrivateKeyAttrs, priv);

    CFErrorRef e = NULL;
    SecKeyRef newKey = SecKeyCreateRandomKey(attrs, &e);
    CFRelease(attrs);
    CFRelease(priv);
    CFRelease(ac);
    if (!newKey) {
        *err = cferr(e, "SecKeyCreateRandomKey failed");
        if (e) CFRelease(e);
        return 1;
    }
    int rc = export_pub(newKey, pub, pub_len, err);
    CFRelease(newKey);
    return rc;
}

int gw_sekey_sign(const char *tag, const char *access_group,
                  const uint8_t *digest, int digest_len,
                  uint8_t **sig, int *sig_len, char **err) {
    *err = NULL;
    SecKeyRef key = load_key(tag, access_group);
    if (!key) {
        *err = strdup("SE key not found");
        return 1;
    }
    CFDataRef dig = CFDataCreate(NULL, digest, (CFIndex)digest_len);
    CFErrorRef e = NULL;
    CFDataRef s = SecKeyCreateSignature(
        key, kSecKeyAlgorithmECDSASignatureDigestX962SHA256, dig, &e);
    CFRelease(dig);
    CFRelease(key);
    if (!s) {
        *err = cferr(e, "SecKeyCreateSignature failed");
        if (e) CFRelease(e);
        return 1;
    }
    CFIndex n = CFDataGetLength(s);
    *sig = malloc((size_t)n);
    memcpy(*sig, CFDataGetBytePtr(s), (size_t)n);
    *sig_len = (int)n;
    CFRelease(s);
    return 0;
}

void gw_sekey_free(void *p) { free(p); }
