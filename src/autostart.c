#define COBJMACROS
#define SECURITY_WIN32

#include "autostart.h"

#include <windows.h>
#include <security.h>
#include <taskschd.h>

#include <wchar.h>

#include "log.h"

static const wchar_t task_name[] = L"nopeDPI";

// Copies text into the XML, escaping the characters that markup uses.
static bool append_escaped(wchar_t *xml, size_t capacity, const wchar_t *text)
{
    size_t length = wcslen(xml);
    for (; *text; ++text) {
        const wchar_t *piece = *text == L'&'   ? L"&amp;"
                               : *text == L'<' ? L"&lt;"
                               : *text == L'>' ? L"&gt;"
                                               : NULL;
        const size_t piece_length = piece ? wcslen(piece) : 1;
        if (capacity - length <= piece_length) {
            return false;
        }
        if (piece) {
            wcscpy(xml + length, piece);
        } else {
            xml[length] = *text;
            xml[length + 1] = L'\0';
        }
        length += piece_length;
    }
    return true;
}

static bool append_text(wchar_t *xml, size_t capacity, const wchar_t *text)
{
    const size_t length = wcslen(xml);
    if (capacity - length <= wcslen(text)) {
        return false;
    }
    wcscpy(xml + length, text);
    return true;
}

// Describes a task that starts this program without its window at the
// user's sign-in, with the highest privileges and no time limit.
static bool write_task_xml(wchar_t *xml, size_t capacity)
{
    wchar_t program[MAX_PATH];
    const DWORD program_length = GetModuleFileNameW(NULL, program, MAX_PATH);
    wchar_t user[256];
    ULONG user_length = sizeof user / sizeof user[0];
    if (!program_length || program_length >= MAX_PATH ||
        !GetUserNameExW(NameSamCompatible, user, &user_length)) {
        return false;
    }
    xml[0] = L'\0';
    return append_text(xml, capacity,
                       L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
                       L"<Task version=\"1.2\" "
                       L"xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
                       L"<RegistrationInfo><Description>Starts nopeDPI in the notification "
                       L"area at sign-in.</Description></RegistrationInfo>"
                       L"<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>") &&
           append_escaped(xml, capacity, user) &&
           append_text(xml, capacity,
                       L"</UserId></LogonTrigger></Triggers>"
                       L"<Principals><Principal id=\"Author\"><UserId>") &&
           append_escaped(xml, capacity, user) &&
           append_text(xml, capacity,
                       L"</UserId><LogonType>InteractiveToken</LogonType>"
                       L"<RunLevel>HighestAvailable</RunLevel></Principal></Principals>"
                       L"<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
                       L"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
                       L"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
                       L"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"
                       L"<Priority>4</Priority></Settings>"
                       L"<Actions Context=\"Author\"><Exec><Command>") &&
           append_escaped(xml, capacity, program) &&
           append_text(xml, capacity,
                       L"</Command><Arguments>--background</Arguments></Exec></Actions></Task>");
}

// Connects to Task Scheduler and opens its root folder.
static ITaskFolder *open_root_folder(void)
{
    ITaskService *service = NULL;
    if (FAILED(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                &IID_ITaskService, (void **)&service))) {
        return NULL;
    }
    VARIANT empty;
    VariantInit(&empty);
    ITaskFolder *folder = NULL;
    BSTR root = SysAllocString(L"\\");
    if (root && SUCCEEDED(ITaskService_Connect(service, empty, empty, empty, empty))) {
        ITaskService_GetFolder(service, root, &folder);
    }
    SysFreeString(root);
    ITaskService_Release(service);
    return folder;
}

bool autostart_enabled(void)
{
    ITaskFolder *folder = open_root_folder();
    if (!folder) {
        return false;
    }
    BSTR name = SysAllocString(task_name);
    IRegisteredTask *task = NULL;
    const bool found = name && SUCCEEDED(ITaskFolder_GetTask(folder, name, &task));
    if (task) {
        IRegisteredTask_Release(task);
    }
    SysFreeString(name);
    ITaskFolder_Release(folder);
    return found;
}

static HRESULT register_task(ITaskFolder *folder, BSTR name)
{
    static wchar_t text[4096];
    if (!write_task_xml(text, sizeof text / sizeof text[0])) {
        return E_FAIL;
    }
    BSTR xml = SysAllocString(text);
    if (!xml) {
        return E_OUTOFMEMORY;
    }
    VARIANT empty;
    VariantInit(&empty);
    IRegisteredTask *task = NULL;
    const HRESULT result =
        ITaskFolder_RegisterTask(folder, name, xml, TASK_CREATE_OR_UPDATE, empty, empty,
                                 TASK_LOGON_INTERACTIVE_TOKEN, empty, &task);
    if (task) {
        IRegisteredTask_Release(task);
    }
    SysFreeString(xml);
    return result;
}

bool set_autostart(bool enable)
{
    ITaskFolder *folder = open_root_folder();
    if (!folder) {
        log_message(LOG_ERROR, "Cannot reach Task Scheduler to change starting with Windows.");
        return false;
    }
    BSTR name = SysAllocString(task_name);
    HRESULT result = E_OUTOFMEMORY;
    if (name) {
        result = enable ? register_task(folder, name) : ITaskFolder_DeleteTask(folder, name, 0);
    }
    if (!enable && result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) {
        result = S_OK;
    }
    SysFreeString(name);
    ITaskFolder_Release(folder);
    if (FAILED(result)) {
        log_message(LOG_ERROR, "%s the sign-in task failed (error 0x%08lx).",
                    enable ? "Creating" : "Removing", (unsigned long)result);
        return false;
    }
    log_message(LOG_INFO, enable ? "nopeDPI now starts in the tray when you sign in."
                                 : "nopeDPI no longer starts when you sign in.");
    return true;
}
