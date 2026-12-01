// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ps5/kernel.h>

#include "elfldr.h"
#include "pt.h"
#include "hook_args.h"
#include "syslang_log.h"

extern unsigned char shellui_hook_elf[];
extern unsigned int shellui_hook_elf_len;
extern int sceSystemServiceParamGetInt(int param_id, int *value);
extern int sceKernelSendNotificationRequest(int device, void *request, size_t size, int blocking);
extern int sceKernelDebugOutText(int channel, const char *text);
extern int sceKernelLoadStartModule(const char *name, size_t argc, const void *argv, uint32_t flags, const void *options, int *result);
extern int sceUserServiceInitialize(const void *params);
extern int sceUserServiceGetForegroundUser(int *user_id);

#ifndef LANGUAGE_ID
#define LANGUAGE_ID 11
#endif

#if LANGUAGE_ID < 0 || LANGUAGE_ID > 30
#error "LANGUAGE_ID must be in the 0-30 range"
#endif

#define SCE_SYSTEM_SERVICE_PARAM_ID_LANG 1

#ifndef SYSLANG_LANGUAGE_TIMEOUT_MS
#define SYSLANG_LANGUAGE_TIMEOUT_MS 15000
#endif
#ifndef SYSLANG_HOME_SETTLE_MS
#define SYSLANG_HOME_SETTLE_MS 3000
#endif

#define SHELLUI_UTIL_PATH "/system_ex/common_ex/lib/libSceShellUIUtil.sprx"
#define HOME_URI "pshomeui:navigateToHome?bootCondition=psButton"

typedef struct ShellUIUtilLaunchParameters {
  uint32_t size;
  uint32_t user_id;
} ShellUIUtilLaunchParameters;

typedef int (*ShellUIUtilInitialize)(void);
typedef int (*ShellUIUtilLaunchByUri)(const char *, ShellUIUtilLaunchParameters *);
// #define LOG_PREFIX "[ps5-syslang-loader]"
#define NOTIFY_PREFIX "PS5 SysLang:"

typedef struct NotifyRequest {
  char reserved[45];
  char message[3075];
} NotifyRequest;

typedef struct LanguageText {
  const char *name;
  const char *already_fmt;
} LanguageText;

#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

static const LanguageText kLanguageTexts[] = {
    {"日本語", "すでに%sです"},
    {"English (United States)", "Already %s"},
    {"Français", "Déjà en %s"},
    {"Español", "Ya está en %s"},
    {"Deutsch", "Bereits %s"},
    {"Italiano", "Già %s"},
    {"Nederlands", "Al %s"},
    {"Português (Portugal)", "Já está em %s"},
    {"Русский", "Уже %s"},
    {"한국어", "이미 %s입니다"},
    {"繁體中文", "已經是%s"},
    {"简体中文", "已经是%s"},
    {"Suomi", "Jo %s"},
    {"Svenska", "Redan %s"},
    {"Dansk", "Allerede %s"},
    {"Norsk", "Allerede %s"},
    {"Polski", "Już %s"},
    {"Português (Brasil)", "Já está em %s"},
    {"English (United Kingdom)", "Already %s"},
    {"Türkçe", "Zaten %s"},
    {"Español (Latinoamérica)", "Ya está en %s"},
    {"العربية", "بالفعل %s"},
    {"Français (Canada)", "Déjà en %s"},
    {"Čeština", "Již %s"},
    {"Magyar", "Már %s"},
    {"Ελληνικά", "Ήδη %s"},
    {"Română", "Deja %s"},
    {"ไทย", "เป็น%sอยู่แล้ว"},
    {"Tiếng Việt", "Đã là %s"},
    {"Bahasa Indonesia", "Sudah %s"},
    {"Українська", "Вже %s"},
};

static int is_valid_language_id(int language_id);
static void notify(const char *fmt, ...);

/*
 * ChangeSystemLanguage schedules managed UI work. A successful return from the
 * injected hook only confirms that the method was invoked; it is not by itself
 * proof that the system language setting has committed. Wait until the system
 * service reports the requested language, then give ShellUI time to finish its
 * page transition before requesting Home navigation.
 */
static int wait_for_language_commit(int language_id)
{
  const unsigned int interval_ms = 100;
  const unsigned int attempts =
      (SYSLANG_LANGUAGE_TIMEOUT_MS + interval_ms - 1) / interval_ms;

  for (unsigned int i = 0; i <= attempts; ++i) {
    int current_language_id = -1;
    if (sceSystemServiceParamGetInt(SCE_SYSTEM_SERVICE_PARAM_ID_LANG,
                                    &current_language_id) == 0 &&
        current_language_id == language_id) {
      return 0;
    }
    if (i != attempts) {
      usleep(interval_ms * 1000);
    }
  }

  return -1;
}

static int return_to_home(void)
{
  int priority = 256;
  int result = sceUserServiceInitialize(&priority);
  SYSLANG_LOG("[ps5-syslang-loader] user_service_init=%#x\n", result);

  int user_id = -1;
  result = sceUserServiceGetForegroundUser(&user_id);
  if (result != 0 || user_id == 0 || user_id == -1) {
    notify("could not get foreground user for Home navigation (%#x)", result);
    return -1;
  }

  int module = sceKernelLoadStartModule(
      SHELLUI_UTIL_PATH, 0, NULL, 0, NULL, NULL);
  if (module < 0) {
    notify("could not load ShellUIUtil (%#x)", module);
    return -1;
  }

  ShellUIUtilInitialize initialize =
      (ShellUIUtilInitialize)kernel_dynlib_dlsym(
          -1, (uint32_t)module, "sceShellUIUtilInitialize");
  ShellUIUtilLaunchByUri launch =
      (ShellUIUtilLaunchByUri)kernel_dynlib_dlsym(
          -1, (uint32_t)module, "sceShellUIUtilLaunchByUri");
  if (!initialize || !launch) {
    notify("ShellUIUtil navigation exports not found");
    return -1;
  }

  result = initialize();
  SYSLANG_LOG("[ps5-syslang-loader] shellui_util_init=%#x\n", result);

  ShellUIUtilLaunchParameters parameters = {
      sizeof(ShellUIUtilLaunchParameters), (uint32_t)user_id};
  result = launch(HOME_URI, &parameters);
  SYSLANG_LOG("[ps5-syslang-loader] home_uri_result=%#x\n", result);
  if (result != 0) {
    notify("return to PS5 Home failed (%#x)", result);
    return -1;
  }
  return 0;
}

static int finish_language_change_and_return_home(int language_id)
{
  if (wait_for_language_commit(language_id)) {
    notify("language change was not confirmed; Home navigation skipped");
    return -1;
  }

  usleep((useconds_t)SYSLANG_HOME_SETTLE_MS * 1000);
  return return_to_home();
}

/*
static void log_line(const char *fmt, ...)
{
  (void)fmt;
  char line[512];
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);

  char output[sizeof(line) + sizeof(LOG_PREFIX) + 4];
  snprintf(output, sizeof(output), LOG_PREFIX " %s\n", line);
  sceKernelDebugOutText(0, output);
}
*/
static void notify(const char *fmt, ...)
{
  NotifyRequest request;
  char message[sizeof(request.message)];
  va_list ap;

  memset(&request, 0, sizeof(request));
  va_start(ap, fmt);
  vsnprintf(message, sizeof(message), fmt, ap);
  va_end(ap);

  snprintf(request.message, sizeof(request.message), NOTIFY_PREFIX " %s", message);
  sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
}

static const char *language_name_from_id(int language_id)
{
  if (!is_valid_language_id(language_id)) {
    return "Unknown";
  }

  return kLanguageTexts[language_id].name;
}

static const char *already_format_from_id(int language_id)
{
  if (!is_valid_language_id(language_id)) {
    return NULL;
  }

  return kLanguageTexts[language_id].already_fmt;
}

static void notify_already_language(int language_id)
{
  const char *fmt = already_format_from_id(language_id);
  if (!fmt) {
    notify("invalid language_id");
    return;
  }

  notify(fmt, language_name_from_id(language_id));
}

static int is_valid_language_id(int language_id)
{
  return language_id >= 0 && language_id < (int)ARRAY_SIZE(kLanguageTexts);
}

int main(void)
{
  setvbuf(stdout, NULL, _IONBF, 0);
  int language_id = LANGUAGE_ID;
  int current_language_id = -1;

  if (sceSystemServiceParamGetInt(SCE_SYSTEM_SERVICE_PARAM_ID_LANG,
                                  &current_language_id) == 0) {
    if (current_language_id == language_id) {
      notify_already_language(language_id);
      /* No language operation is pending, but still honor the Home action. */
      usleep((useconds_t)SYSLANG_HOME_SETTLE_MS * 1000);
      return return_to_home() == 0 ? 0 : 1;
    }

    // log_line("current language=%d target=%d", current_language_id, language_id);
  }// else {
    // log_line("failed to query current language via sceSystemServiceParamGetInt(%d); continuing", SCE_SYSTEM_SERVICE_PARAM_ID_LANG);
  //}

  if (elfldr_sanity_check(shellui_hook_elf, shellui_hook_elf_len)) {
    notify("embedded hook ELF is invalid");
    return 1;
  }

  // log_line("finding SceShellUI");

  pid_t pid = elfldr_find_pid("SceShellUI");
  if (pid < 0) {
    notify("SceShellUI not found");
    return 1;
  }

  struct syslang_hook_args hook_args = {0};
  if (elfldr_resolve_language_args(pid, &hook_args)) {
    notify("could not resolve ShellUI language hook exports");
    return 1;
  }
  SYSLANG_LOG("[ps5-syslang-loader] attaching pid=%d target=%d\n", pid, language_id);
  if (pt_attach_event_wait(pid, 5000)) {
    notify("could not acquire a verified ShellUI wait site");
    return 1;
  }
  SYSLANG_LOG("[ps5-syslang-loader] attached pid=%d\n", pid);

  // log_line("injecting hook ELF into pid=%d", pid);

  struct elfldr_injection injection = {0};
  if (elfldr_exec_preserved(pid, shellui_hook_elf, &hook_args, &injection)) {
    notify("preserved injection failed");
    return 1;
  }

  int status = -1;
  for (int i = 0; i < 100 && status == -1; ++i) {
    if (kernel_proc_copyout(pid, injection.status_addr, &status, sizeof(status))) {
      notify("failed to read hook completion status");
      return 1;
    }
    if (status == -1) {
      usleep(50000);
    }
  }
  SYSLANG_LOG("[ps5-syslang-loader] pid=%d target=%d hook_result=%#x\n",
         pid, language_id, status);
  /* Managed exceptions also return normally and must release their mappings.
   * A timeout leaves memory intact because the hook may still be using it. */
  if (status != -1 && elfldr_cleanup_preserved(pid, &injection)) {
    notify("language hook returned, but resource cleanup failed");
    return 1;
  }
  if (status != 0) {
    notify("hook failed or timed out (%#x)", status);
    return 1;
  }

  /*
   * The hook has returned successfully. Its managed language operation may
   * finish asynchronously, so do not navigate Home until the system service
   * reports the target language and ShellUI has had a short settling period.
   */
  if (finish_language_change_and_return_home(language_id)) {
    return 1;
  }
  return 0;
}
