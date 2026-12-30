// SPDX-License-Identifier: GPL-3.0-only
//
// Thin JNI shim over the Go exports in main.go. Compiled only for Android
// (and for the host JNI smoke test with -tags foxjni), so plain `go test` /
// `go vet` on a developer machine needs no jni.h.
//
// Kotlin side (AETHONE): object com.chakcaad.aethone.fox.FoxNative {
//   @JvmStatic external fun nativeVersion(): String
//   @JvmStatic external fun nativeApiLevel(): Int
//   @JvmStatic external fun nativeStart(configJson: String): String
//   @JvmStatic external fun nativeStop(): String
//   @JvmStatic external fun nativeStatus(): String
//   // core_api 2:
//   @JvmStatic external fun nativeRefresh(requestJson: String): String
//   @JvmStatic external fun nativeTakeCredential(): String   // reply holds a secret
//   // core_api 2 revision 2.1 (capability "credential_ack"):
//   @JvmStatic external fun nativeAckCredential(requestJson: String): String
//   // core_api 2 revision 2.2 (capability "session_exchange"):
//   @JvmStatic external fun nativeExchangeSession(requestJson: String): String
//   // revision 2.3 draft (capability "session_end", M4.6.1, not released):
//   @JvmStatic external fun nativeEndSession(requestJson: String): String
// }

//go:build android || foxjni

#include <jni.h>
#include <stdlib.h>
#include "_cgo_export.h"

static jstring take(JNIEnv *env, char *s) {
    jstring out = (*env)->NewStringUTF(env, s ? s : "");
    if (s) FoxFree(s);
    return out;
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeVersion(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return take(env, FoxVersion());
}

JNIEXPORT jint JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeApiLevel(JNIEnv *env, jclass clazz) {
    (void)env; (void)clazz;
    return (jint)FoxApiLevel();
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeStart(JNIEnv *env, jclass clazz, jstring cfg) {
    (void)clazz;
    if (cfg == NULL) return take(env, FoxStart(NULL));
    const char *c = (*env)->GetStringUTFChars(env, cfg, NULL);
    if (c == NULL) return NULL; /* OutOfMemoryError already pending */
    char *res = FoxStart((char *)c);
    (*env)->ReleaseStringUTFChars(env, cfg, c);
    return take(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeStop(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return take(env, FoxStop());
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeStatus(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return take(env, FoxStatus());
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeRefresh(JNIEnv *env, jclass clazz, jstring req) {
    (void)clazz;
    if (req == NULL) return take(env, FoxRefresh(NULL));
    const char *c = (*env)->GetStringUTFChars(env, req, NULL);
    if (c == NULL) return NULL; /* OutOfMemoryError already pending */
    char *res = FoxRefresh((char *)c);
    (*env)->ReleaseStringUTFChars(env, req, c);
    return take(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeTakeCredential(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return take(env, FoxTakeCredential());
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeAckCredential(JNIEnv *env, jclass clazz, jstring req) {
    (void)clazz;
    if (req == NULL) return take(env, FoxAckCredential(NULL));
    const char *c = (*env)->GetStringUTFChars(env, req, NULL);
    if (c == NULL) return NULL; /* OutOfMemoryError already pending */
    char *res = FoxAckCredential((char *)c);
    (*env)->ReleaseStringUTFChars(env, req, c);
    return take(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeExchangeSession(JNIEnv *env, jclass clazz, jstring req) {
    (void)clazz;
    if (req == NULL) return take(env, FoxExchangeSession(NULL));
    const char *c = (*env)->GetStringUTFChars(env, req, NULL);
    if (c == NULL) return NULL; /* OutOfMemoryError already pending */
    char *res = FoxExchangeSession((char *)c);
    (*env)->ReleaseStringUTFChars(env, req, c);
    return take(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_chakcaad_aethone_fox_FoxNative_nativeEndSession(JNIEnv *env, jclass clazz, jstring req) {
    (void)clazz;
    if (req == NULL) return take(env, FoxEndSession(NULL));
    const char *c = (*env)->GetStringUTFChars(env, req, NULL);
    if (c == NULL) return NULL; /* OutOfMemoryError already pending */
    char *res = FoxEndSession((char *)c);
    (*env)->ReleaseStringUTFChars(env, req, c);
    return take(env, res);
}
