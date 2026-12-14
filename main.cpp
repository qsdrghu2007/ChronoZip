#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "api.h"

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <cwctype>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

bool receiveShellSelection(std::vector<Path>& paths);

namespace fs = std::filesystem;

namespace {

constexpr wchar_t kWindowClass[] = L"ChronoZip.MainWindow";
constexpr UINT WM_APP_WORK_PROGRESS = WM_APP + 10;
constexpr UINT WM_APP_WORK_DONE = WM_APP + 11;
constexpr UINT_PTR kTokenTimer = 1;

enum ControlId : int {
    ID_NAV_CREATE = 101,
    ID_NAV_TOKEN,
    ID_NAV_UNPACK,

    ID_CREATE_FIRST = 200,
    ID_CREATE_SOURCE = 220,
    ID_CREATE_SOURCE_FILE,
    ID_CREATE_SOURCE_FOLDER,
    ID_CREATE_ARCHIVE,
    ID_CREATE_ARCHIVE_BROWSE,
    ID_CREATE_KEY,
    ID_CREATE_KEY_BROWSE,
    ID_CREATE_LEVEL,
    ID_CREATE_SUBMIT,
    ID_CREATE_PROGRESS,
    ID_CREATE_STATUS,
    ID_CREATE_MODE = 205,
    ID_CREATE_MODE_LABEL,
    ID_CREATE_SECURITY_NOTE,
    ID_CREATE_MINUTES_LABEL,
    ID_CREATE_MINUTES,
    ID_CREATE_LAST = 299,

    ID_TOKEN_FIRST = 300,
    ID_TOKEN_KEY = 320,
    ID_TOKEN_KEY_BROWSE,
    ID_TOKEN_VALUE,
    ID_TOKEN_COUNTDOWN,
    ID_TOKEN_COPY,
    ID_TOKEN_FILL,
    ID_TOKEN_STATUS,
    ID_TOKEN_NOTICE,
    ID_TOKEN_REQUEST_LABEL,
    ID_TOKEN_REQUEST,
    ID_TOKEN_AUTHORIZE,
    ID_TOKEN_AUTH_LABEL,
    ID_TOKEN_AUTH,
    ID_TOKEN_AUTH_COPY,
    ID_TOKEN_AUTH_FILL,
    ID_TOKEN_CHALLENGE_NOTICE,
    ID_TOKEN_LAST = 399,

    ID_UNPACK_FIRST = 400,
    ID_UNPACK_ARCHIVE = 420,
    ID_UNPACK_ARCHIVE_BROWSE,
    ID_UNPACK_KEY_REF,
    ID_UNPACK_CODE,
    ID_UNPACK_OUTPUT,
    ID_UNPACK_OUTPUT_BROWSE,
    ID_UNPACK_SUBMIT,
    ID_UNPACK_PROGRESS,
    ID_UNPACK_STATUS,
    ID_UNPACK_OPEN,
    ID_UNPACK_REQUEST_LABEL,
    ID_UNPACK_REQUEST,
    ID_UNPACK_REQUEST_ACTION,
    ID_UNPACK_REQUEST_COPY,
    ID_UNPACK_COUNTDOWN,
    ID_UNPACK_RESPONSE_LABEL,
    ID_UNPACK_LAST = 499
};

enum class WorkKind : LPARAM {
    Create = 1,
    Unpack = 2
};

struct WorkResult {
    WorkKind kind = WorkKind::Create;
    bool ok = false;
    std::wstring message;
    fs::path archive;
    fs::path key;
    fs::path target;
    bool challenge = false;
};

enum class StartupMode {
    None,
    Pack,
    Unpack,
    Token
};

struct StartupRequest {
    StartupMode mode = StartupMode::None;
    std::vector<Path> paths;
};

StartupRequest ParseStartupRequest() {
    StartupRequest request;
    int argumentCount = 0;
    LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argumentCount);
    if (arguments == nullptr) {
        return request;
    }

    std::vector<Path> barePaths;
    auto setRequest = [&request](StartupMode mode, std::vector<Path> paths) {
        request.mode = mode;
        request.paths = std::move(paths);
    };
    auto flushBarePaths = [&]() {
        if (barePaths.empty()) {
            return;
        }
        if (barePaths.size() > 1) {
            setRequest(StartupMode::Pack, std::move(barePaths));
        } else {
            const std::wstring argument = barePaths.front().wstring();
            std::wstring extension = fs::path(argument).extension().wstring();
            std::transform(
                extension.begin(), extension.end(), extension.begin(),
                [](wchar_t character) {
                    return static_cast<wchar_t>(std::towlower(character));
                });
            const StartupMode mode =
                extension == L".czip" ? StartupMode::Unpack :
                extension == L".ckey" ? StartupMode::Token :
                StartupMode::Pack;
            setRequest(mode, std::move(barePaths));
        }
        barePaths.clear();
    };

    for (int i = 1; i < argumentCount; ++i) {
        const std::wstring argument = arguments[i];
        if (argument == L"--pack") {
            flushBarePaths();
            std::vector<Path> paths;
            while (i + 1 < argumentCount &&
                   !std::wstring(arguments[i + 1]).starts_with(L"--")) {
                paths.emplace_back(arguments[++i]);
            }
            setRequest(StartupMode::Pack, std::move(paths));
            continue;
        }
        if ((argument == L"--unpack" || argument == L"--token") &&
            i + 1 < argumentCount) {
            flushBarePaths();
            const StartupMode mode =
                argument == L"--unpack" ? StartupMode::Unpack : StartupMode::Token;
            std::vector<Path> paths{Path(arguments[++i])};
            setRequest(mode, std::move(paths));
            continue;
        }
        if (argument.starts_with(L"--")) {
            continue;
        }
        barePaths.emplace_back(argument);
    }
    flushBarePaths();
    LocalFree(arguments);
    return request;
}

std::wstring GetControlText(HWND control) {
    const int length = GetWindowTextLengthW(control);
    if (length <= 0) {
        return {};
    }
    std::wstring text(static_cast<size_t>(length) + 1, L'\0');
    const int copied = GetWindowTextW(control, text.data(), length + 1);
    text.resize(copied > 0 ? static_cast<size_t>(copied) : 0);
    return text;
}

std::wstring Trim(const std::wstring& text) {
    size_t first = 0;
    while (first < text.size() && std::iswspace(text[first])) {
        ++first;
    }
    size_t last = text.size();
    while (last > first && std::iswspace(text[last - 1])) {
        --last;
    }
    return text.substr(first, last - first);
}

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) {
        return std::wstring(text.begin(), text.end());
    }
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size);
    return result;
}

std::string WideToUtf8(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int size = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0,
        nullptr, nullptr);
    if (size <= 0) {
        return {};
    }
    std::string result(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size,
        nullptr, nullptr);
    return result;
}

std::wstring ExceptionText(const std::exception& error) {
    const std::wstring text = Utf8ToWide(error.what());
    return text.empty() ? L"未知错误" : text;
}

std::wstring Number(int value) {
    return std::to_wstring(value);
}

bool ParseRequestMinutes(const std::wstring& text, int* minutes) {
    const std::wstring trimmed = Trim(text);
    if (trimmed.empty()) {
        return false;
    }
    int value = 0;
    for (wchar_t character : trimmed) {
        if (character < L'0' || character > L'9') {
            return false;
        }
        value = value * 10 + static_cast<int>(character - L'0');
        if (value > 600) {
            return false;
        }
    }
    if (value < 1) {
        return false;
    }
    *minutes = value;
    return true;
}

template <typename Function>
Function LoadFunction(HMODULE module, const char* name) {
    FARPROC address = GetProcAddress(module, name);
    Function function = nullptr;
    static_assert(sizeof(function) == sizeof(address));
    memcpy(&function, &address, sizeof(function));
    return function;
}

std::wstring SourceDisplayName(const fs::path& source) {
    std::error_code ec;
    std::wstring name;
    if (fs::is_directory(source, ec)) {
        name = source.filename().wstring();
    } else {
        name = source.stem().wstring();
        if (name.empty()) {
            name = source.filename().wstring();
        }
    }
    if (name.empty()) {
        name = source.root_name().wstring();
    }
    return name.empty() ? L"archive" : name;
}

std::wstring ArchiveDisplayName(const fs::path& archive) {
    std::wstring name = archive.stem().wstring();
    if (name.empty()) {
        name = L"解压内容";
    }
    return name;
}

fs::path UnusedName(fs::path path) {
    std::error_code ec;
    const auto base = path.parent_path() / path.stem();
    const auto ext = path.extension().wstring();
    for (int n=2; fs::exists(path, ec); ++n)
        path = base.wstring() + L" (" + std::to_wstring(n) + L")" + ext;
    return path;
}

fs::path DefaultKeyPath(const fs::path& archive) {
    fs::path finalArchive = archive;
    if (finalArchive.extension().empty()) {
        finalArchive += L".czip";
    }
    fs::path parent = finalArchive.parent_path();
    if (parent.empty()) {
        std::error_code ec;
        parent = fs::current_path(ec);
        if (ec) {
            parent.clear();
        }
    }
    std::wstring base = finalArchive.stem().wstring();
    if (base.empty()) {
        base = finalArchive.filename().wstring();
    }
    if (base.empty()) {
        base = L"archive";
    }
    return UnusedName(parent / (base + L".ckey"));
}

fs::path SuggestedArchivePath(const fs::path& source) {
    fs::path parent = source.parent_path();
    if (parent.empty()) {
        parent = fs::current_path();
    }
    return UnusedName(parent / (SourceDisplayName(source) + L".czip"));
}

fs::path SuggestedArchivePath(const std::vector<Path>& sources) {
    if (sources.size() <= 1) {
        return SuggestedArchivePath(sources.front());
    }
    fs::path parent = sources.front().parent_path();
    if (parent.empty()) {
        parent = fs::current_path();
    }
    std::wstring folderName = parent.filename().wstring();
    if (folderName.empty()) {
        folderName = parent.root_name().wstring();
    }
    if (folderName.empty()) {
        folderName = L"archive";
    }
    return UnusedName(parent / (folderName + L".czip"));
}

bool EnsureParentDirectory(const fs::path& path, std::wstring* error) {
    const fs::path parent = path.parent_path();
    if (parent.empty()) {
        return true;
    }
    std::error_code ec;
    fs::create_directories(parent, ec);
    if (ec) {
        if (error != nullptr) {
            *error = L"无法创建目录：\n" + parent.wstring() + L"\n\n" +
                Utf8ToWide(ec.message());
        }
        return false;
    }
    return true;
}

fs::path WithDefaultExtension(fs::path path, const wchar_t* extension) {
    if (path.extension().empty()) {
        path += extension;
    }
    return path;
}

fs::path UniqueUnpackTarget(const fs::path& parent, const fs::path& archive) {
    const std::wstring base = ArchiveDisplayName(archive);
    std::error_code ec;
    for (int index = 1; index < 10000; ++index) {
        std::wstring folder = base;
        if (index > 1) {
            folder += L" (" + std::to_wstring(index) + L")";
        }
        const fs::path candidate = parent / folder;
        const bool exists = fs::exists(candidate, ec);
        if (ec) {
            ec.clear();
        }
        if (!exists) {
            return candidate;
        }
    }
    return parent / (base + L" (new)");
}

int FitDpi(int desired) {
    RECT r{};
    SystemParametersInfoW(SPI_GETWORKAREA,0,&r,0);
    return std::min({desired,int((r.right-r.left)*96/1090),int((r.bottom-r.top)*96/795)});
}
int GetSystemDpiCompat() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using GetDpiForSystemFn = UINT(WINAPI*)();
    if (user32 != nullptr) {
        const auto getDpi = LoadFunction<GetDpiForSystemFn>(
            user32, "GetDpiForSystem");
        if (getDpi != nullptr) {
            return static_cast<int>(getDpi());
        }
    }
    HDC screen = GetDC(nullptr);
    const int dpi = screen != nullptr ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
    if (screen != nullptr) {
        ReleaseDC(nullptr, screen);
    }
    return dpi > 0 ? dpi : 96;
}

int GetWindowDpiCompat(HWND window) {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    if (user32 != nullptr) {
        const auto getDpi = LoadFunction<GetDpiForWindowFn>(
            user32, "GetDpiForWindow");
        if (getDpi != nullptr) {
            const UINT dpi = getDpi(window);
            if (dpi != 0) {
                return static_cast<int>(dpi);
            }
        }
    }
    return GetSystemDpiCompat();
}

void EnablePerMonitorDpiAwareness() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    using SetDpiContextFn = BOOL(WINAPI*)(HANDLE);
    using SetDpiAwareFn = BOOL(WINAPI*)();
    if (user32 != nullptr) {
        const auto setContext = LoadFunction<SetDpiContextFn>(
            user32, "SetProcessDpiAwarenessContext");
        if (setContext != nullptr &&
            setContext(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-4)))) {
            return;
        }
        const auto setAware = LoadFunction<SetDpiAwareFn>(
            user32, "SetProcessDPIAware");
        if (setAware != nullptr) {
            setAware();
        }
    }
}

bool CopyTextToClipboard(HWND owner, const std::wstring& text) {
    if (!OpenClipboard(owner)) {
        return false;
    }
    EmptyClipboard();
    const SIZE_T bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (memory == nullptr) {
        CloseClipboard();
        return false;
    }
    void* destination = GlobalLock(memory);
    if (destination == nullptr) {
        GlobalFree(memory);
        CloseClipboard();
        return false;
    }
    memcpy(destination, text.c_str(), bytes);
    GlobalUnlock(memory);
    if (SetClipboardData(CF_UNICODETEXT, memory) == nullptr) {
        GlobalFree(memory);
        CloseClipboard();
        return false;
    }
    CloseClipboard();
    return true;
}

bool BrowseForFolder(HWND owner, const wchar_t* title, fs::path* selected) {
    BROWSEINFOW browse{};
    browse.hwndOwner = owner;
    browse.lpszTitle = title;
    browse.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
    PIDLIST_ABSOLUTE item = SHBrowseForFolderW(&browse);
    if (item == nullptr) {
        return false;
    }
    wchar_t path[MAX_PATH]{};
    const bool ok = SHGetPathFromIDListW(item, path) != FALSE;
    CoTaskMemFree(item);
    if (ok) {
        *selected = path;
    }
    return ok;
}

bool OpenFileDialog(
    HWND owner,
    const wchar_t* title,
    const wchar_t* filter,
    const wchar_t* defaultExtension,
    const fs::path& initial,
    fs::path* selected) {
    std::vector<wchar_t> buffer(32768, L'\0');
    const std::wstring initialText = initial.wstring();
    if (!initialText.empty()) {
        wcsncpy(buffer.data(), initialText.c_str(), buffer.size() - 1);
    }

    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    dialog.lpstrTitle = title;
    dialog.lpstrDefExt = defaultExtension;
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST |
        OFN_NOCHANGEDIR | OFN_HIDEREADONLY;

    if (GetOpenFileNameW(&dialog) == FALSE) {
        return false;
    }
    *selected = buffer.data();
    return true;
}

bool OpenFilesDialog(
    HWND owner,
    const wchar_t* title,
    const wchar_t* filter,
    const fs::path& initial,
    std::vector<Path>* selected) {
    std::vector<wchar_t> buffer(1 << 20, L'\0');
    const std::wstring initialText = initial.wstring();
    if (!initialText.empty()) {
        wcsncpy(buffer.data(), initialText.c_str(), buffer.size() - 1);
    }

    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    dialog.lpstrTitle = title;
    dialog.Flags = OFN_EXPLORER | OFN_ALLOWMULTISELECT | OFN_FILEMUSTEXIST |
        OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY;

    if (GetOpenFileNameW(&dialog) == FALSE) {
        return false;
    }
    selected->clear();
    const size_t firstLength = wcslen(buffer.data());
    if (firstLength + 1 >= buffer.size() || buffer[firstLength + 1] == L'\0') {
        selected->emplace_back(buffer.data());
        return true;
    }
    const fs::path directory(buffer.data(), buffer.data() + firstLength);
    size_t position = firstLength + 1;
    while (position < buffer.size() && buffer[position] != L'\0') {
        const size_t partLength = wcslen(buffer.data() + position);
        selected->push_back(
            directory / fs::path(buffer.data() + position,
                                 buffer.data() + position + partLength));
        position += partLength + 1;
    }
    return true;
}

bool SaveFileDialog(
    HWND owner,
    const wchar_t* title,
    const wchar_t* filter,
    const wchar_t* defaultExtension,
    const fs::path& initial,
    fs::path* selected) {
    std::vector<wchar_t> buffer(32768, L'\0');
    const std::wstring initialText = initial.wstring();
    if (!initialText.empty()) {
        wcsncpy(buffer.data(), initialText.c_str(), buffer.size() - 1);
    }

    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    dialog.lpstrTitle = title;
    dialog.lpstrDefExt = defaultExtension;
    dialog.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR |
        OFN_OVERWRITEPROMPT;

    if (GetSaveFileNameW(&dialog) == FALSE) {
        return false;
    }
    *selected = buffer.data();
    return true;
}

class MainWindow {
public:
    explicit MainWindow(HINSTANCE instance)
        : instance_(instance), dpi_(FitDpi(GetSystemDpiCompat())) {
    }

    ~MainWindow() {
        DeleteGdiObjects();
    }

    bool Create(int showCommand) {
        WNDCLASSEXW windowClass{};
        windowClass.cbSize = sizeof(windowClass);
        windowClass.style = CS_HREDRAW | CS_VREDRAW;
        windowClass.lpfnWndProc = &MainWindow::StaticWindowProc;
        windowClass.hInstance = instance_;
        windowClass.hIcon = LoadIconW(
            GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101));
        windowClass.hIconSm = windowClass.hIcon;
        windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        windowClass.hbrBackground = nullptr;
        windowClass.lpszClassName = kWindowClass;
        if (RegisterClassExW(&windowClass) == 0) {
            return false;
        }

        RECT rect{0, 0, Scale(1060), Scale(728)};
        AdjustWindowRectEx(
            &rect, WS_OVERLAPPEDWINDOW, FALSE, WS_EX_CONTROLPARENT);
        hwnd_ = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            kWindowClass,
            L"ChronoZip",
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            nullptr,
            nullptr,
            instance_,
            this);
        if (hwnd_ == nullptr) {
            return false;
        }

        DragAcceptFiles(hwnd_, TRUE);
        ShowWindow(hwnd_, showCommand);
        UpdateWindow(hwnd_);
        return true;
    }

    void ApplyStartupRequest(const StartupRequest& request) {
        if (request.mode == StartupMode::None) {
            return;
        }
        if (request.mode == StartupMode::Pack) {
            keyTouched_ = false;
            archiveTouched_ = false;
            SetCreateSources(request.paths);
            SwitchPage(Page::Create);
            return;
        }
        if (request.paths.empty()) {
            return;
        }
        const std::wstring path = request.paths.front().wstring();
        if (request.mode == StartupMode::Token) {
            SetWindowTextW(
                GetDlgItem(hwnd_, ID_TOKEN_KEY), path.c_str());
            ResetTokenCache();
            SwitchPage(Page::Token);
            OnTokenKeyChanged();
            return;
        }

        SetWindowTextW(
            GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE), path.c_str());
        const fs::path archive(path);
        fs::path output = archive.parent_path();
        if (output.empty()) {
            std::error_code error;
            output = fs::current_path(error);
        }
        if (!output.empty()) {
            SetWindowTextW(
                GetDlgItem(hwnd_, ID_UNPACK_OUTPUT), output.wstring().c_str());
        }
        outputTouched_ = false;
        SwitchPage(Page::Unpack);
        OnUnpackArchiveChanged();
    }

    HWND WindowHandle() const {
        return hwnd_;
    }

private:
    enum class Page {
        Create = 0,
        Token = 1,
        Unpack = 2
    };

    static LRESULT CALLBACK StaticWindowProc(
        HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
        MainWindow* self = reinterpret_cast<MainWindow*>(
            GetWindowLongPtrW(window, GWLP_USERDATA));
        if (message == WM_NCCREATE) {
            const auto* create = reinterpret_cast<CREATESTRUCTW*>(lParam);
            self = static_cast<MainWindow*>(create->lpCreateParams);
            self->hwnd_ = window;
            SetWindowLongPtrW(
                window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        }
        if (self == nullptr) {
            return DefWindowProcW(window, message, wParam, lParam);
        }
        return self->WindowProc(message, wParam, lParam);
    }

    int Scale(int value) const {
        return MulDiv(value, dpi_, 96);
    }

    HFONT MakeFont(int points, int weight) const {
        LOGFONTW font{};
        font.lfHeight = -MulDiv(points, dpi_, 72);
        font.lfWeight = weight;
        font.lfCharSet = DEFAULT_CHARSET;
        font.lfQuality = CLEARTYPE_QUALITY;
        wcscpy_s(font.lfFaceName, L"Microsoft YaHei UI");
        return CreateFontIndirectW(&font);
    }

    void DeleteFonts() {
        const HFONT fonts[] = {
            regularFont_, mediumFont_, buttonFont_, smallFont_,
            pageTitleFont_, tokenFont_
        };
        for (HFONT font : fonts) {
            if (font != nullptr) {
                DeleteObject(font);
            }
        }
        regularFont_ = nullptr;
        mediumFont_ = nullptr;
        buttonFont_ = nullptr;
        smallFont_ = nullptr;
        pageTitleFont_ = nullptr;
        tokenFont_ = nullptr;
    }

    void CreateFonts() {
        DeleteFonts();
        regularFont_ = MakeFont(10, FW_NORMAL);
        mediumFont_ = MakeFont(11, FW_NORMAL);
        buttonFont_ = MakeFont(10, FW_SEMIBOLD);
        smallFont_ = MakeFont(9, FW_NORMAL);
        pageTitleFont_ = MakeFont(24, FW_SEMIBOLD);
        tokenFont_ = MakeFont(11, FW_SEMIBOLD);
    }

    void CreateGdiObjects() {
        backgroundBrush_ = CreateSolidBrush(RGB(245, 248, 250));
        sidebarBrush_ = CreateSolidBrush(RGB(255, 255, 255));
        cardBrush_ = CreateSolidBrush(RGB(255, 255, 255));
        hintBrush_ = CreateSolidBrush(RGB(244, 249, 249));
        accentBrush_ = CreateSolidBrush(RGB(13, 148, 136));
        borderPen_ = CreatePen(PS_SOLID, Scale(1), RGB(220, 231, 234));
        dividerPen_ = CreatePen(PS_SOLID, Scale(1), RGB(230, 238, 240));
    }

    void DeleteGdiObjects() {
        HBRUSH brushes[] = {
            backgroundBrush_, sidebarBrush_, cardBrush_, hintBrush_, accentBrush_
        };
        for (HBRUSH brush : brushes) {
            if (brush != nullptr) {
                DeleteObject(brush);
            }
        }
        HPEN pens[] = {borderPen_, dividerPen_};
        for (HPEN pen : pens) {
            if (pen != nullptr) {
                DeleteObject(pen);
            }
        }
        backgroundBrush_ = nullptr;
        sidebarBrush_ = nullptr;
        cardBrush_ = nullptr;
        hintBrush_ = nullptr;
        accentBrush_ = nullptr;
        borderPen_ = nullptr;
        dividerPen_ = nullptr;
    }

    HWND CreateStatic(int id, const wchar_t* text, DWORD style = 0) {
        HWND control = CreateWindowExW(
            0, L"STATIC", text,
            WS_CHILD | WS_VISIBLE | style,
            0, 0, 0, 0, hwnd_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        ApplyFont(control, regularFont_);
        return control;
    }

    HWND CreateEdit(
        int id, const wchar_t* text = L"", bool readOnly = false,
        DWORD extraStyle = 0) {
        DWORD style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_LEFT |
            ES_AUTOHSCROLL | extraStyle;
        if (readOnly) {
            style |= ES_READONLY;
        }
        HWND control = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", text, style,
            0, 0, 0, 0, hwnd_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        SendMessageW(control, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
            MAKELPARAM(Scale(8), Scale(8)));
        ApplyFont(control, regularFont_);
        return control;
    }

    HWND CreateButton(int id, const wchar_t* text) {
        HWND control = CreateWindowExW(
            0, L"BUTTON", text,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
            0, 0, 0, 0, hwnd_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        ApplyFont(control, buttonFont_);
        return control;
    }

    void ApplyFont(HWND control, HFONT font) const {
        if (control != nullptr && font != nullptr) {
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        }
    }

    void ApplyAllFonts() {
        for (int id = ID_CREATE_FIRST; id <= ID_CREATE_LAST; ++id) {
            ApplyFont(GetDlgItem(hwnd_, id), regularFont_);
        }
        for (int id = ID_TOKEN_FIRST; id <= ID_TOKEN_LAST; ++id) {
            ApplyFont(GetDlgItem(hwnd_, id), regularFont_);
        }
        for (int id = ID_UNPACK_FIRST; id <= ID_UNPACK_LAST; ++id) {
            ApplyFont(GetDlgItem(hwnd_, id), regularFont_);
        }
        const int buttons[] = {
            ID_NAV_CREATE, ID_NAV_TOKEN, ID_NAV_UNPACK,
            ID_CREATE_SOURCE_FILE, ID_CREATE_SOURCE_FOLDER,
            ID_CREATE_ARCHIVE_BROWSE, ID_CREATE_KEY_BROWSE,
            ID_CREATE_SUBMIT, ID_TOKEN_KEY_BROWSE, ID_TOKEN_COPY,
            ID_TOKEN_FILL, ID_TOKEN_AUTHORIZE, ID_TOKEN_AUTH_COPY,
            ID_TOKEN_AUTH_FILL, ID_UNPACK_ARCHIVE_BROWSE,
            ID_UNPACK_OUTPUT_BROWSE, ID_UNPACK_SUBMIT, ID_UNPACK_OPEN,
            ID_UNPACK_REQUEST_ACTION, ID_UNPACK_REQUEST_COPY
        };
        for (int id : buttons) {
            ApplyFont(GetDlgItem(hwnd_, id), buttonFont_);
        }
        ApplyFont(GetDlgItem(hwnd_, ID_TOKEN_VALUE), tokenFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_TOKEN_COUNTDOWN), mediumFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_TOKEN_NOTICE), smallFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_TOKEN_CHALLENGE_NOTICE), smallFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_CREATE_STATUS), smallFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_CREATE_SECURITY_NOTE), smallFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_TOKEN_STATUS), smallFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_UNPACK_KEY_REF), smallFont_);
        ApplyFont(GetDlgItem(hwnd_, ID_UNPACK_STATUS), smallFont_);
    }

    bool InitializeControls();
    void Layout();
    void LayoutCreatePage();
    void LayoutTokenPage();
    void LayoutUnpackPage();
    void PlaceField(
        int labelId, int editId, int button1Id, int button2Id,
        int labelY, int editY, int editHeight,
        int button1Width, int button2Width);
    void ShowPage(Page page);
    void SwitchPage(Page page);
    void PaintWindow(HWND window);
    void DrawOwnerButton(const DRAWITEMSTRUCT& item);

    void SetStatus(int statusId, const std::wstring& text, bool error = false);
    void ShowError(const std::wstring& title, const std::wstring& message);
    void BrowseCreateSourceFile();
    void BrowseCreateSourceFolder();
    void BrowseCreateArchive();
    void BrowseCreateKey();
    void SetCreateSources(
        const std::vector<Path>& sources, bool updateDefaults = true);
    void UpdateSourceLabel();
    std::vector<Path> CurrentCreateSources() const;
    void UpdateCreateDefaults(bool suggestArchive = true);
    void OnCreateFieldChanged(int id);
    void UpdateCreateSecurityNote();
    void ApplyCreateModeLayout(bool challenge);
    bool SelectedChallengeMode() const;
    int SelectedCompressionLevel() const;
    void StartCreate();
    void FinishCreate(WorkResult* result);

    fs::path TokenKeyPath() const;
    bool TokenKeyUsesChallenge() const;
    void ApplyTokenModeLayout(bool challenge);
    void OnTokenKeyChanged();
    void ResetTokenCache();
    void UpdateToken(bool force = false);
    void BrowseTokenKey();
    void AuthorizeChallengeRequest();
    void CopyChallengeAuthorization();
    void FillUnpackWithChallengeAuthorization();
    void CopyToken();
    void FillUnpackWithToken();

    void OnUnpackArchiveChanged();
    void OnUnpackOutputChanged();
    void BrowseUnpackArchive();
    void BrowseUnpackOutput();
    bool CurrentUnpackUsesChallenge();
    void ApplyUnpackModeLayout(bool challenge);
    void DestroyUnpackSession();
    void GenerateChallengeRequest();
    void CopyChallengeRequest();
    void UpdateChallengeRequest();
    void SetSessionControlsEnabled(bool enabled);
    void StartUnpack();
    void FinishUnpack(WorkResult* result);
    void OpenLastUnpackedLocation();

    void OnCommand(WPARAM wParam);
    LRESULT WindowProc(UINT message, WPARAM wParam, LPARAM lParam);

    HINSTANCE instance_ = nullptr;
    HWND hwnd_ = nullptr;
    int dpi_ = 96;
    int sidebarWidth_ = 0;
    RECT cardRect_{};
    Page page_ = Page::Create;

    HFONT regularFont_ = nullptr;
    HFONT mediumFont_ = nullptr;
    HFONT buttonFont_ = nullptr;
    HFONT smallFont_ = nullptr;
    HFONT pageTitleFont_ = nullptr;
    HFONT tokenFont_ = nullptr;

    HBRUSH backgroundBrush_ = nullptr;
    HBRUSH sidebarBrush_ = nullptr;
    HBRUSH cardBrush_ = nullptr;
    HBRUSH hintBrush_ = nullptr;
    HBRUSH accentBrush_ = nullptr;
    HPEN borderPen_ = nullptr;
    HPEN dividerPen_ = nullptr;

    bool createBusy_ = false;
    bool unpackBusy_ = false;
    bool keyTouched_ = false;
    bool archiveTouched_ = false;
    bool outputTouched_ = false;
    bool updatingSourceText_ = false;
    std::vector<Path> sourcePaths_;

    std::wstring cachedKey_;
    int64_t cachedSlot_ = -1;
    std::wstring cachedToken_;
    std::wstring cachedAuthorization_;
    std::wstring cachedRequest_;
    Session unpackSession_;
    fs::path sessionArchive_;
    fs::path lastUnpackedTarget_;
};

bool MainWindow::InitializeControls() {
    dpi_ = FitDpi(GetWindowDpiCompat(hwnd_));
    CreateFonts();
    CreateGdiObjects();

    CreateButton(ID_NAV_CREATE, L"创建压缩包");
    CreateButton(ID_NAV_TOKEN, L"签发口令");
    CreateButton(ID_NAV_UNPACK, L"解压文件");

    CreateStatic(ID_CREATE_FIRST, L"源文件或文件夹");
    CreateEdit(
        ID_CREATE_SOURCE, L"", false,
        ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL);
    CreateButton(ID_CREATE_SOURCE_FILE, L"选择文件");
    CreateButton(ID_CREATE_SOURCE_FOLDER, L"选择文件夹");
    CreateStatic(ID_CREATE_FIRST + 1, L"压缩包保存位置");
    CreateEdit(ID_CREATE_ARCHIVE);
    CreateButton(ID_CREATE_ARCHIVE_BROWSE, L"浏览");
    CreateStatic(ID_CREATE_FIRST + 2, L"私钥文件");
    CreateEdit(ID_CREATE_KEY);
    CreateButton(ID_CREATE_KEY_BROWSE, L"浏览");
    CreateStatic(ID_CREATE_FIRST + 3, L"压缩级别");
    HWND level = CreateWindowExW(
        WS_EX_CLIENTEDGE, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST,
        0, 0, 0, Scale(180), hwnd_,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_CREATE_LEVEL)),
        instance_, nullptr);
    const wchar_t* levels[] = {
        L"0 · 存储",
        L"1 · Zstandard 快速",
        L"3 · Zstandard",
        L"6 · Zstandard 均衡",
        L"15 · Zstandard 高压缩",
        L"99 · LZMA2 最高压缩"
    };
    for (const wchar_t* item : levels) {
        SendMessageW(level, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item));
    }
    SendMessageW(level, CB_SETCURSEL, 3, 0);
    ApplyFont(level, regularFont_);
    CreateStatic(ID_CREATE_MODE_LABEL, L"加密模式");
    HWND mode = CreateWindowExW(
        WS_EX_CLIENTEDGE, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST,
        0, 0, 0, Scale(180), hwnd_,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_CREATE_MODE)),
        instance_, nullptr);
    SendMessageW(
        mode, CB_ADDSTRING, 0,
        reinterpret_cast<LPARAM>(L"时间口令（兼容旧版）"));
    SendMessageW(
        mode, CB_ADDSTRING, 0,
        reinterpret_cast<LPARAM>(L"请求授权（推荐）"));
    SendMessageW(mode, CB_SETCURSEL, 0, 0);
    ApplyFont(mode, regularFont_);
    CreateStatic(
        ID_CREATE_MINUTES_LABEL, L"有效期（1～600 分钟）");
    CreateEdit(ID_CREATE_MINUTES, L"5", false, ES_NUMBER);
    CreateButton(ID_CREATE_SUBMIT, L"创建压缩包");
    CreateWindowExW(
        0, PROGRESS_CLASSW, L"",
        WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
        0, 0, 0, 0, hwnd_,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_CREATE_PROGRESS)),
        instance_, nullptr);
    CreateStatic(ID_CREATE_STATUS, L"准备就绪", SS_NOPREFIX);
    CreateStatic(
        ID_CREATE_FIRST + 4,
        L"请保留新生成的 .ckey 文件。它绑定当前 Windows 账户，请勿随包分享。",
        SS_NOPREFIX);
    CreateStatic(
        ID_CREATE_SECURITY_NOTE,
        L"时间口令方便，但历史口令可能被重放。",
        SS_NOPREFIX);

    CreateStatic(ID_TOKEN_FIRST, L"私钥文件 (.ckey)");
    CreateEdit(ID_TOKEN_KEY);
    CreateButton(ID_TOKEN_KEY_BROWSE, L"浏览");
    CreateStatic(ID_TOKEN_FIRST + 1, L"当前口令");
    CreateEdit(ID_TOKEN_VALUE, L"", true, ES_MULTILINE | ES_AUTOVSCROLL);
    CreateStatic(ID_TOKEN_COUNTDOWN, L"请选择私钥", SS_NOPREFIX);
    CreateButton(ID_TOKEN_COPY, L"复制口令");
    CreateButton(ID_TOKEN_FILL, L"填入解压");
    CreateStatic(ID_TOKEN_STATUS, L"口令每 30 秒自动更新", SS_NOPREFIX);
    CreateStatic(ID_TOKEN_FIRST + 2, L"安全提示", SS_NOPREFIX);
    CreateStatic(
        ID_TOKEN_NOTICE,
        L"实验版功能\n"
        L"仅支持当前 Windows 账户使用\n"
        L"请妥善保管私钥，不要发送给他人\n"
        L"口令可被历史重放，请勿在不可信环境使用",
        SS_NOPREFIX);

    CreateStatic(ID_TOKEN_REQUEST_LABEL, L"接收方的请求码（76 字符）");
    CreateEdit(
        ID_TOKEN_REQUEST, L"", false,
        ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL);
    CreateButton(ID_TOKEN_AUTHORIZE, L"签发授权码");
    CreateStatic(ID_TOKEN_AUTH_LABEL, L"授权码（80 字符）");
    CreateEdit(
        ID_TOKEN_AUTH, L"", true,
        ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL);
    CreateButton(ID_TOKEN_AUTH_COPY, L"复制授权码");
    CreateButton(ID_TOKEN_AUTH_FILL, L"填入解压");
    CreateStatic(
        ID_TOKEN_CHALLENGE_NOTICE,
        L"仅为可信请求签发。来回传码方式下，单独截获请求码或授权码无法直接重放，"
        L"但不能阻止接收者留存已解出的内容。",
        SS_NOPREFIX);

    CreateStatic(ID_UNPACK_FIRST, L"ChronoZip 压缩包 (.czip)");
    CreateEdit(ID_UNPACK_ARCHIVE);
    CreateButton(ID_UNPACK_ARCHIVE_BROWSE, L"浏览");
    CreateStatic(ID_UNPACK_FIRST + 1, L"授权方式");
    CreateStatic(ID_UNPACK_KEY_REF, L"", SS_NOPREFIX);
    CreateStatic(ID_UNPACK_FIRST + 2, L"时间口令或授权码");
    CreateEdit(
        ID_UNPACK_CODE, L"", false,
        ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL);
    CreateStatic(ID_UNPACK_FIRST + 3, L"输出父目录");
    CreateEdit(ID_UNPACK_OUTPUT);
    CreateButton(ID_UNPACK_OUTPUT_BROWSE, L"浏览");
    CreateButton(ID_UNPACK_SUBMIT, L"开始解压");
    CreateWindowExW(
        0, PROGRESS_CLASSW, L"",
        WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
        0, 0, 0, 0, hwnd_,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_UNPACK_PROGRESS)),
        instance_, nullptr);
    CreateStatic(ID_UNPACK_STATUS, L"请选择压缩包并输入当前口令", SS_NOPREFIX);
    CreateButton(ID_UNPACK_OPEN, L"打开所在位置");
    CreateStatic(ID_UNPACK_REQUEST_LABEL, L"请求码（76 字符）");
    CreateEdit(
        ID_UNPACK_REQUEST, L"", true,
        ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL);
    CreateButton(ID_UNPACK_REQUEST_ACTION, L"生成请求码");
    CreateButton(ID_UNPACK_REQUEST_COPY, L"复制请求码");
    CreateStatic(ID_UNPACK_COUNTDOWN, L"尚未生成请求码", SS_NOPREFIX);
    CreateStatic(ID_UNPACK_RESPONSE_LABEL, L"授权码（80 字符）");

    SendMessageW(GetDlgItem(hwnd_, ID_CREATE_PROGRESS), PBM_SETRANGE32, 0, 100);
    SendMessageW(GetDlgItem(hwnd_, ID_UNPACK_PROGRESS), PBM_SETRANGE32, 0, 100);
    EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_OPEN), FALSE);
    EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_COPY), FALSE);
    EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_FILL), FALSE);
    EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_REQUEST_COPY), FALSE);
    UpdateCreateSecurityNote();
    ApplyTokenModeLayout(false);
    ApplyUnpackModeLayout(false);
    ApplyAllFonts();
    ShowPage(Page::Create);
    Layout();
    return true;
}

void MainWindow::Layout() {
    if (hwnd_ == nullptr || cardBrush_ == nullptr) {
        return;
    }
    RECT client{};
    GetClientRect(hwnd_, &client);
    const int width = client.right;
    const int height = client.bottom;
    sidebarWidth_ = Scale(224);
    cardRect_.left = sidebarWidth_ + Scale(34);
    cardRect_.top = Scale(126);
    cardRect_.right = std::max(
        static_cast<int>(cardRect_.left) + Scale(500), width - Scale(32));
    cardRect_.bottom = std::max(
        static_cast<int>(cardRect_.top) + Scale(560), height - Scale(28));

    const int navLeft = Scale(20);
    const int navWidth = sidebarWidth_ - Scale(40);
    int navTop = Scale(132);
    for (int id : {ID_NAV_CREATE, ID_NAV_TOKEN, ID_NAV_UNPACK}) {
        SetWindowPos(
            GetDlgItem(hwnd_, id), nullptr, navLeft, navTop,
            navWidth, Scale(52), SWP_NOZORDER);
        navTop += Scale(60);
    }

    LayoutCreatePage();
    LayoutTokenPage();
    LayoutUnpackPage();
}

void MainWindow::PlaceField(
    int labelId, int editId, int button1Id, int button2Id,
    int labelY, int editY, int editHeight,
    int button1Width, int button2Width) {
    const int left = cardRect_.left + Scale(24);
    const int right = cardRect_.right - Scale(24);
    SetWindowPos(
        GetDlgItem(hwnd_, labelId), nullptr,
        left, labelY, right - left, Scale(22), SWP_NOZORDER);

    int buttonSpace = 0;
    if (button1Id != 0) {
        buttonSpace += Scale(button1Width);
    }
    if (button2Id != 0) {
        buttonSpace += Scale(button2Width) + Scale(10);
    }
    const int gap = buttonSpace > 0 ? Scale(10) : 0;
    const int editWidth = right - left - buttonSpace - gap;
    SetWindowPos(
        GetDlgItem(hwnd_, editId), nullptr, left, editY,
        std::max(Scale(120), editWidth), editHeight, SWP_NOZORDER);

    int buttonLeft = left + editWidth + gap;
    if (button1Id != 0) {
        SetWindowPos(
            GetDlgItem(hwnd_, button1Id), nullptr, buttonLeft, editY,
            Scale(button1Width), editHeight, SWP_NOZORDER);
        buttonLeft += Scale(button1Width) + Scale(10);
    }
    if (button2Id != 0) {
        SetWindowPos(
            GetDlgItem(hwnd_, button2Id), nullptr, buttonLeft, editY,
            Scale(button2Width), editHeight, SWP_NOZORDER);
    }
}

void MainWindow::LayoutCreatePage() {
    const int left = cardRect_.left + Scale(24);
    const int right = cardRect_.right - Scale(24);
    int y = cardRect_.top + Scale(24);
    PlaceField(
        ID_CREATE_FIRST, ID_CREATE_SOURCE,
        ID_CREATE_SOURCE_FILE, ID_CREATE_SOURCE_FOLDER,
        y, y + Scale(24), Scale(58), 88, 102);
    y += Scale(100);
    PlaceField(
        ID_CREATE_FIRST + 1, ID_CREATE_ARCHIVE,
        ID_CREATE_ARCHIVE_BROWSE, 0,
        y, y + Scale(24), Scale(36), 88, 0);
    y += Scale(78);
    PlaceField(
        ID_CREATE_FIRST + 2, ID_CREATE_KEY,
        ID_CREATE_KEY_BROWSE, 0,
        y, y + Scale(24), Scale(36), 88, 0);
    y += Scale(78);
    const int gap = Scale(12);
    const bool challenge = SelectedChallengeMode();
    const int columnCount = challenge ? 3 : 2;
    const int columnWidth =
        (right - left - gap * (columnCount - 1)) / columnCount;
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_FIRST + 3), nullptr,
        left, y, columnWidth, Scale(22), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_MODE_LABEL), nullptr,
        left + columnWidth + gap, y, columnWidth, Scale(22), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_LEVEL), nullptr,
        left, y + Scale(24), columnWidth, Scale(180), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_MODE), nullptr,
        left + columnWidth + gap, y + Scale(24),
        columnWidth, Scale(180), SWP_NOZORDER);
    if (challenge) {
        const int minutesLeft = left + (columnWidth + gap) * 2;
        SetWindowPos(
            GetDlgItem(hwnd_, ID_CREATE_MINUTES_LABEL), nullptr,
            minutesLeft, y, columnWidth, Scale(22), SWP_NOZORDER);
        SetWindowPos(
            GetDlgItem(hwnd_, ID_CREATE_MINUTES), nullptr,
            minutesLeft, y + Scale(24), columnWidth, Scale(36), SWP_NOZORDER);
    }
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_SECURITY_NOTE), nullptr,
        left, y + Scale(52), right - left, Scale(42), SWP_NOZORDER);
    y += Scale(102);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_SUBMIT), nullptr,
        left, y, Scale(188), Scale(44), SWP_NOZORDER);
    y += Scale(60);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_PROGRESS), nullptr,
        left, y, right - left, Scale(9), SWP_NOZORDER);
    y += Scale(22);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_STATUS), nullptr,
        left, y, right - left, Scale(24), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_CREATE_FIRST + 4), nullptr,
        left, cardRect_.bottom - Scale(56), right - left, Scale(28),
        SWP_NOZORDER);
}

void MainWindow::LayoutTokenPage() {
    const int left = cardRect_.left + Scale(24);
    const int right = cardRect_.right - Scale(24);
    int y = cardRect_.top + Scale(24);
    PlaceField(
        ID_TOKEN_FIRST, ID_TOKEN_KEY, ID_TOKEN_KEY_BROWSE, 0,
        y, y + Scale(24), Scale(36), 88, 0);

    y += Scale(78);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_FIRST + 1), nullptr,
        left, y, right - left, Scale(22), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_VALUE), nullptr,
        left, y + Scale(24), right - left, Scale(58), SWP_NOZORDER);
    y += Scale(100);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_COUNTDOWN), nullptr,
        left, y + Scale(9), Scale(210), Scale(28), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_COPY), nullptr,
        right - Scale(294), y, Scale(138), Scale(42), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_FILL), nullptr,
        right - Scale(146), y, Scale(146), Scale(42), SWP_NOZORDER);
    y += Scale(58);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_STATUS), nullptr,
        left, y, right - left, Scale(24), SWP_NOZORDER);
    y += Scale(42);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_FIRST + 2), nullptr,
        left, y, right - left, Scale(22), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_NOTICE), nullptr,
        left, y + Scale(26), right - left,
        std::max(Scale(100),
            static_cast<int>(cardRect_.bottom) - y - Scale(48)),
        SWP_NOZORDER);

    y = cardRect_.top + Scale(102);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_REQUEST_LABEL), nullptr,
        left, y, right - left, Scale(20), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_REQUEST), nullptr,
        left, y + Scale(20), right - left, Scale(52), SWP_NOZORDER);
    y += Scale(80);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_AUTHORIZE), nullptr,
        left, y, Scale(168), Scale(40), SWP_NOZORDER);
    y += Scale(50);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_AUTH_LABEL), nullptr,
        left, y, right - left, Scale(20), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_AUTH), nullptr,
        left, y + Scale(20), right - left, Scale(54), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_AUTH_COPY), nullptr,
        right - Scale(292), y + Scale(82), Scale(138), Scale(38),
        SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_AUTH_FILL), nullptr,
        right - Scale(144), y + Scale(82), Scale(144), Scale(38),
        SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_STATUS), nullptr,
        left, y + Scale(128), right - left, Scale(42), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_TOKEN_CHALLENGE_NOTICE), nullptr,
        left, cardRect_.bottom - Scale(86), right - left, Scale(62),
        SWP_NOZORDER);
}

void MainWindow::LayoutUnpackPage() {
    const int left = cardRect_.left + Scale(24);
    const int right = cardRect_.right - Scale(24);
    int y = cardRect_.top + Scale(16);
    PlaceField(
        ID_UNPACK_FIRST, ID_UNPACK_ARCHIVE,
        ID_UNPACK_ARCHIVE_BROWSE, 0,
        y, y + Scale(24), Scale(36), 88, 0);
    y += Scale(68);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_FIRST + 1), nullptr,
        left, y, right - left, Scale(18), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_KEY_REF), nullptr,
        left, y + Scale(18), right - left, Scale(40), SWP_NOZORDER);
    y += Scale(64);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_REQUEST_LABEL), nullptr,
        left, y, right - left, Scale(18), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_REQUEST), nullptr,
        left, y + Scale(20), right - left, Scale(46), SWP_NOZORDER);
    y += Scale(70);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_REQUEST_ACTION), nullptr,
        left, y, Scale(144), Scale(38), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_COUNTDOWN), nullptr,
        left + Scale(154), y + Scale(7),
        std::max(Scale(120), right - left - Scale(288)), Scale(24),
        SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_REQUEST_COPY), nullptr,
        right - Scale(124), y, Scale(124), Scale(38), SWP_NOZORDER);
    y += Scale(46);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_FIRST + 2), nullptr,
        left, y, right - left, Scale(22), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_RESPONSE_LABEL), nullptr,
        left, y, right - left, Scale(22), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_CODE), nullptr,
        left, y + Scale(20), right - left, Scale(48), SWP_NOZORDER);
    y += Scale(72);
    PlaceField(
        ID_UNPACK_FIRST + 3, ID_UNPACK_OUTPUT,
        ID_UNPACK_OUTPUT_BROWSE, 0,
        y, y + Scale(24), Scale(36), 88, 0);
    y += Scale(64);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_SUBMIT), nullptr,
        left, y, Scale(188), Scale(44), SWP_NOZORDER);
    y += Scale(50);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_PROGRESS), nullptr,
        left, y, right - left, Scale(9), SWP_NOZORDER);
    y += Scale(16);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_STATUS), nullptr,
        left, y, right - left, Scale(38), SWP_NOZORDER);
    SetWindowPos(
        GetDlgItem(hwnd_, ID_UNPACK_OPEN), nullptr,
        left, y + Scale(42), Scale(164), Scale(36), SWP_NOZORDER);
}

void MainWindow::ShowPage(Page page) {
    page_ = page;
    const bool showCreate = page == Page::Create;
    const bool showToken = page == Page::Token;
    const bool showUnpack = page == Page::Unpack;
    for (int id = ID_CREATE_FIRST; id <= ID_CREATE_LAST; ++id) {
        HWND control = GetDlgItem(hwnd_, id);
        if (control != nullptr) {
            ShowWindow(control, showCreate ? SW_SHOW : SW_HIDE);
        }
    }
    for (int id = ID_TOKEN_FIRST; id <= ID_TOKEN_LAST; ++id) {
        HWND control = GetDlgItem(hwnd_, id);
        if (control != nullptr) {
            ShowWindow(control, showToken ? SW_SHOW : SW_HIDE);
        }
    }
    for (int id = ID_UNPACK_FIRST; id <= ID_UNPACK_LAST; ++id) {
        HWND control = GetDlgItem(hwnd_, id);
        if (control != nullptr) {
            ShowWindow(control, showUnpack ? SW_SHOW : SW_HIDE);
        }
    }
    ApplyTokenModeLayout(TokenKeyUsesChallenge());
    ApplyUnpackModeLayout(CurrentUnpackUsesChallenge());
    ApplyCreateModeLayout(SelectedChallengeMode());
    InvalidateRect(GetDlgItem(hwnd_, ID_NAV_CREATE), nullptr, TRUE);
    InvalidateRect(GetDlgItem(hwnd_, ID_NAV_TOKEN), nullptr, TRUE);
    InvalidateRect(GetDlgItem(hwnd_, ID_NAV_UNPACK), nullptr, TRUE);
    InvalidateRect(hwnd_, nullptr, TRUE);
}

void MainWindow::SwitchPage(Page page) {
    ShowPage(page);
    int focusId = ID_CREATE_SOURCE;
    if (page == Page::Token) {
        focusId = ID_TOKEN_KEY;
    } else if (page == Page::Unpack) {
        focusId = ID_UNPACK_ARCHIVE;
    }
    SetFocus(GetDlgItem(hwnd_, focusId));
}

void MainWindow::PaintWindow(HWND window) {
    PAINTSTRUCT paint{};
    HDC dc = BeginPaint(window, &paint);
    RECT client{};
    GetClientRect(window, &client);
    FillRect(dc, &client, backgroundBrush_);

    RECT sidebar{0, 0, sidebarWidth_, client.bottom};
    FillRect(dc, &sidebar, sidebarBrush_);
    HPEN oldPen = static_cast<HPEN>(SelectObject(dc, dividerPen_));
    MoveToEx(dc, sidebarWidth_ - 1, 0, nullptr);
    LineTo(dc, sidebarWidth_ - 1, client.bottom);

    SelectObject(dc, accentBrush_);
    SelectObject(dc, GetStockObject(NULL_PEN));
    RoundRect(
        dc, Scale(24), Scale(24), Scale(64), Scale(64),
        Scale(12), Scale(12));

    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    HFONT oldFont = static_cast<HFONT>(SelectObject(dc, pageTitleFont_));
    RECT logoText{Scale(24), Scale(25), Scale(64), Scale(63)};
    DrawTextW(
        dc, L"CZ", -1, &logoText,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    SelectObject(dc, mediumFont_);
    SetTextColor(dc, RGB(22, 43, 50));
    RECT brand{Scale(76), Scale(23), sidebarWidth_ - Scale(18), Scale(49)};
    DrawTextW(
        dc, L"ChronoZip", -1, &brand,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(dc, smallFont_);
    SetTextColor(dc, RGB(109, 128, 135));
    RECT brandSub{Scale(76), Scale(49), sidebarWidth_ - Scale(18), Scale(72)};
    DrawTextW(
        dc, L"离线加密压缩工具", -1, &brandSub,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    SelectObject(dc, dividerPen_);
    MoveToEx(dc, Scale(20), Scale(94), nullptr);
    LineTo(dc, sidebarWidth_ - Scale(20), Scale(94));

    RECT cardShadow = cardRect_;
    OffsetRect(&cardShadow, 0, Scale(2));
    SelectObject(dc, hintBrush_);
    SelectObject(dc, GetStockObject(NULL_PEN));
    RoundRect(
        dc, cardShadow.left, cardShadow.top,
        cardShadow.right, cardShadow.bottom, Scale(16), Scale(16));

    SelectObject(dc, cardBrush_);
    SelectObject(dc, borderPen_);
    RoundRect(
        dc, cardRect_.left, cardRect_.top,
        cardRect_.right, cardRect_.bottom, Scale(16), Scale(16));

    SelectObject(dc, pageTitleFont_);
    SetTextColor(dc, RGB(22, 43, 50));
    RECT title{cardRect_.left, Scale(34), cardRect_.right, Scale(74)};
    const wchar_t* titleText =
        page_ == Page::Create ? L"创建压缩包" :
        page_ == Page::Token ? L"签发口令" : L"解压文件";
    DrawTextW(
        dc, titleText, -1, &title,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    SelectObject(dc, regularFont_);
    SetTextColor(dc, RGB(104, 124, 132));
    RECT subtitle{cardRect_.left, Scale(77), cardRect_.right, Scale(108)};
    const wchar_t* subtitleText =
        page_ == Page::Create
            ? L"选择时间口令或请求授权，将文件打包为 ChronoZip 压缩包"
            : page_ == Page::Token
                ? L"按私钥类型生成时间口令，或为可信请求签发授权码"
                : L"自动识别旧时间口令包或请求授权包";
    DrawTextW(
        dc, subtitleText, -1, &subtitle,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    SelectObject(dc, oldFont);
    SelectObject(dc, oldPen);
    EndPaint(window, &paint);
}

void MainWindow::DrawOwnerButton(const DRAWITEMSTRUCT& item) {
    RECT rect = item.rcItem;
    const int id = static_cast<int>(item.CtlID);
    const bool selected = (item.itemState & ODS_SELECTED) != 0;
    const bool disabled = (item.itemState & ODS_DISABLED) != 0;
    const bool focused = (item.itemState & ODS_FOCUS) != 0;
    const bool nav = id == ID_NAV_CREATE || id == ID_NAV_TOKEN ||
        id == ID_NAV_UNPACK;
    const bool primary = id == ID_CREATE_SUBMIT || id == ID_TOKEN_COPY ||
        id == ID_TOKEN_AUTHORIZE || id == ID_UNPACK_SUBMIT ||
        id == ID_UNPACK_REQUEST_ACTION;
    const bool active =
        (page_ == Page::Create && id == ID_NAV_CREATE) ||
        (page_ == Page::Token && id == ID_NAV_TOKEN) ||
        (page_ == Page::Unpack && id == ID_NAV_UNPACK);

    COLORREF fillColor = RGB(255, 255, 255);
    COLORREF borderColor = RGB(210, 224, 227);
    COLORREF textColor = RGB(36, 65, 73);
    if (nav && active) {
        fillColor = RGB(226, 246, 244);
        borderColor = fillColor;
        textColor = RGB(10, 117, 110);
    } else if (primary) {
        fillColor = RGB(13, 148, 136);
        borderColor = fillColor;
        textColor = RGB(255, 255, 255);
    } else if (nav) {
        borderColor = RGB(255, 255, 255);
    }
    if (selected && !disabled) {
        if (primary) {
            fillColor = RGB(10, 120, 111);
        } else if (active) {
            fillColor = RGB(211, 240, 237);
        } else {
            fillColor = RGB(242, 248, 249);
        }
    }
    if (disabled) {
        fillColor = RGB(234, 240, 242);
        borderColor = RGB(222, 230, 232);
        textColor = RGB(143, 157, 162);
    }

    HBRUSH fill = CreateSolidBrush(fillColor);
    HPEN border = CreatePen(PS_SOLID, Scale(1), borderColor);
    HBRUSH oldBrush = static_cast<HBRUSH>(SelectObject(item.hDC, fill));
    HPEN oldPen = static_cast<HPEN>(SelectObject(item.hDC, border));
    RoundRect(
        item.hDC, rect.left, rect.top, rect.right, rect.bottom,
        Scale(nav ? 12 : 10), Scale(nav ? 12 : 10));

    if (nav && active) {
        RECT accent{
            rect.left + Scale(1), rect.top + Scale(11),
            rect.left + Scale(4), rect.bottom - Scale(11)};
        FillRect(item.hDC, &accent, accentBrush_);
    }

    SetBkMode(item.hDC, TRANSPARENT);
    SetTextColor(item.hDC, textColor);
    HFONT oldFont = static_cast<HFONT>(
        SelectObject(item.hDC, nav ? mediumFont_ : buttonFont_));
    const std::wstring text = GetControlText(item.hwndItem);
    RECT textRect = rect;
    if (nav) {
        textRect.left += Scale(16);
    }
    DrawTextW(
        item.hDC, text.c_str(), static_cast<int>(text.size()), &textRect,
        (nav ? DT_LEFT : DT_CENTER) |
        DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if (focused) {
        RECT focus = rect;
        InflateRect(&focus, -Scale(4), -Scale(4));
        DrawFocusRect(item.hDC, &focus);
    }

    SelectObject(item.hDC, oldFont);
    SelectObject(item.hDC, oldPen);
    SelectObject(item.hDC, oldBrush);
    DeleteObject(fill);
    DeleteObject(border);
}

void MainWindow::SetStatus(
    int statusId, const std::wstring& text, bool error) {
    HWND status = GetDlgItem(hwnd_, statusId);
    SetWindowTextW(status, text.c_str());
    if (error) {
        MessageBeep(MB_ICONWARNING);
    }
}

void MainWindow::ShowError(
    const std::wstring& title, const std::wstring& message) {
    MessageBoxW(
        hwnd_, message.c_str(), title.c_str(), MB_OK | MB_ICONERROR);
}

void MainWindow::UpdateCreateDefaults(bool suggestArchive) {
    const std::vector<Path> sources = CurrentCreateSources();
    std::wstring archiveText =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_CREATE_ARCHIVE)));
    const bool hasSource = !sources.empty();
    if (suggestArchive && hasSource && !archiveTouched_) {
        const fs::path archive = SuggestedArchivePath(sources);
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_CREATE_ARCHIVE), archive.wstring().c_str());
        archiveText = archive.wstring();
    }
    if (!keyTouched_) {
        fs::path key;
        if (!archiveText.empty()) {
            key = DefaultKeyPath(fs::path(archiveText));
        } else if (hasSource) {
            key = DefaultKeyPath(SuggestedArchivePath(sources));
        }
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_CREATE_KEY),
            key.empty() ? L"" : key.wstring().c_str());
    }
}

void MainWindow::OnCreateFieldChanged(int id) {
    HWND focused = GetFocus();
    if (id == ID_CREATE_SOURCE && !updatingSourceText_) {
        sourcePaths_.clear();
        UpdateSourceLabel();
    }
    if (id == ID_CREATE_KEY && focused == GetDlgItem(hwnd_, ID_CREATE_KEY)) {
        keyTouched_ = true;
    }
    if (id == ID_CREATE_ARCHIVE &&
        focused == GetDlgItem(hwnd_, ID_CREATE_ARCHIVE)) {
        archiveTouched_ = true;
    }
    if (id == ID_CREATE_SOURCE || id == ID_CREATE_ARCHIVE) {
        UpdateCreateDefaults(id == ID_CREATE_SOURCE);
    } else if (id == ID_CREATE_MODE) {
        UpdateCreateSecurityNote();
        const bool challenge = SelectedChallengeMode();
        ApplyCreateModeLayout(challenge);
        LayoutCreatePage();
    }
}

void MainWindow::ApplyCreateModeLayout(bool challenge) {
    const bool visible = page_ == Page::Create && challenge;
    for (int id : {ID_CREATE_MINUTES_LABEL, ID_CREATE_MINUTES}) {
        HWND control = GetDlgItem(hwnd_, id);
        ShowWindow(control, visible ? SW_SHOW : SW_HIDE);
        EnableWindow(control, visible ? TRUE : FALSE);
    }
}

void MainWindow::UpdateCreateSecurityNote() {
    const wchar_t* text = SelectedChallengeMode()
        ? L"双方需交换请求码和授权码。只截获这两段码无法解压，"
          L"接收者仍可留存解出的内容。"
        : L"时间口令每 30 秒更新，发送一次即可。截获旧口令的人可能用当时的时间解压。";
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_CREATE_SECURITY_NOTE), text);
}

bool MainWindow::SelectedChallengeMode() const {
    return SendMessageW(
        GetDlgItem(hwnd_, ID_CREATE_MODE), CB_GETCURSEL, 0, 0) == 1;
}

std::vector<Path> MainWindow::CurrentCreateSources() const {
    if (!sourcePaths_.empty()) {
        return sourcePaths_;
    }
    const std::wstring text =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_CREATE_SOURCE)));
    if (text.empty()) {
        return {};
    }
    return {Path(text)};
}

void MainWindow::UpdateSourceLabel() {
    std::wstring label = L"源文件或文件夹";
    if (sourcePaths_.size() > 1) {
        label += L"（已选 " + std::to_wstring(sourcePaths_.size()) +
            L" 项，可滚动查看全部路径）";
    }
    SetWindowTextW(GetDlgItem(hwnd_, ID_CREATE_FIRST), label.c_str());
}

void MainWindow::SetCreateSources(
    const std::vector<Path>& sources, bool updateDefaults) {
    updatingSourceText_ = true;
    sourcePaths_ = sources;
    std::wstring text;
    for (size_t index = 0; index < sourcePaths_.size(); ++index) {
        if (index > 0) {
            text += L"\r\n";
        }
        text += sourcePaths_[index].wstring();
    }
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_CREATE_SOURCE), text.c_str());
    updatingSourceText_ = false;
    UpdateSourceLabel();
    if (updateDefaults) {
        UpdateCreateDefaults();
    }
}

void MainWindow::BrowseCreateSourceFile() {
    std::vector<Path> selected;
    const fs::path initial = sourcePaths_.empty()
        ? fs::path(Trim(GetControlText(GetDlgItem(hwnd_, ID_CREATE_SOURCE))))
        : sourcePaths_.front();
    if (!OpenFilesDialog(
            hwnd_, L"选择要压缩的文件",
            L"所有文件 (*.*)\0*.*\0\0", initial, &selected)) {
        return;
    }
    SetCreateSources(selected);
}

void MainWindow::BrowseCreateSourceFolder() {
    fs::path selected;
    if (!BrowseForFolder(hwnd_, L"选择要压缩的文件夹", &selected)) {
        return;
    }
    SetCreateSources({selected});
}

void MainWindow::BrowseCreateArchive() {
    fs::path selected;
    const fs::path initial(
        GetControlText(GetDlgItem(hwnd_, ID_CREATE_ARCHIVE)));
    if (!SaveFileDialog(
            hwnd_, L"保存 ChronoZip 压缩包",
            L"ChronoZip 压缩包 (*.czip)\0*.czip\0所有文件 (*.*)\0*.*\0\0",
            L"czip", initial, &selected)) {
        return;
    }
    selected = WithDefaultExtension(selected, L".czip");
    std::wstring error;
    if (!EnsureParentDirectory(selected, &error)) {
        ShowError(L"无法创建目录", error);
        return;
    }
    archiveTouched_ = true;
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_CREATE_ARCHIVE), selected.wstring().c_str());
    UpdateCreateDefaults();
}

void MainWindow::BrowseCreateKey() {
    fs::path selected;
    const fs::path initial(GetControlText(GetDlgItem(hwnd_, ID_CREATE_KEY)));
    if (!SaveFileDialog(
            hwnd_, L"保存新私钥",
            L"ChronoZip 私钥 (*.ckey)\0*.ckey\0所有文件 (*.*)\0*.*\0\0",
            L"ckey", initial, &selected)) {
        return;
    }
    std::wstring error;
    if (!EnsureParentDirectory(selected, &error)) {
        ShowError(L"无法创建目录", error);
        return;
    }
    keyTouched_ = true;
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_CREATE_KEY), selected.wstring().c_str());
}

int MainWindow::SelectedCompressionLevel() const {
    const int index = static_cast<int>(SendMessageW(
        GetDlgItem(hwnd_, ID_CREATE_LEVEL), CB_GETCURSEL, 0, 0));
    const int levels[] = {0, 1, 3, 6, 15, 99};
    if (index < 0 || index >= static_cast<int>(std::size(levels))) {
        return 6;
    }
    return levels[index];
}

void MainWindow::StartCreate() {
    if (createBusy_) {
        return;
    }
    const std::vector<Path> sources = CurrentCreateSources();
    std::wstring archiveText =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_CREATE_ARCHIVE)));
    std::wstring keyText =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_CREATE_KEY)));
    if (sources.empty()) {
        ShowError(L"缺少源路径", L"请选择要压缩的文件或文件夹。");
        return;
    }
    for (const fs::path& source : sources) {
        std::error_code sourceError;
        if (!fs::exists(source, sourceError)) {
            ShowError(
                L"源路径不存在",
                L"请确认源文件或文件夹仍然存在。\n\n" + source.wstring());
            return;
        }
    }
    const bool challenge = SelectedChallengeMode();
    int minutes = 5;
    if (challenge) {
        const std::wstring minutesText = Trim(
            GetControlText(GetDlgItem(hwnd_, ID_CREATE_MINUTES)));
        if (!ParseRequestMinutes(minutesText, &minutes)) {
            ShowError(
                L"有效期无效",
                L"请输入 1～600 之间的整数分钟数。");
            SetFocus(GetDlgItem(hwnd_, ID_CREATE_MINUTES));
            return;
        }
    }
    if (archiveText.empty()) {
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_CREATE_ARCHIVE),
            SuggestedArchivePath(sources).wstring().c_str());
        archiveText = SuggestedArchivePath(sources).wstring();
    }
    fs::path archive = WithDefaultExtension(
        fs::path(archiveText), L".czip");
    if (keyText.empty()) {
        keyText = DefaultKeyPath(archive).wstring();
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_CREATE_KEY), keyText.c_str());
    }
    const fs::path key(keyText);
    std::wstring directoryError;
    if (!EnsureParentDirectory(archive, &directoryError) ||
        !EnsureParentDirectory(key, &directoryError)) {
        ShowError(L"无法创建目录", directoryError);
        return;
    }
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_CREATE_ARCHIVE), archive.wstring().c_str());
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_CREATE_KEY), key.wstring().c_str());

    createBusy_ = true;
    EnableWindow(GetDlgItem(hwnd_, ID_CREATE_SUBMIT), FALSE);
    SendMessageW(GetDlgItem(hwnd_, ID_CREATE_PROGRESS), PBM_SETPOS, 0, 0);
    SetStatus(ID_CREATE_STATUS, L"正在准备压缩任务…");

    HWND window = hwnd_;
    const int level = SelectedCompressionLevel();
    auto lastProgress = std::make_shared<std::atomic<int>>(-1);
    std::thread([=, this]() {
        auto* result = new WorkResult{};
        result->kind = WorkKind::Create;
        result->archive = archive;
        result->key = key;
        result->challenge = challenge;
        try {
            Progress callback = [window, lastProgress](int value) {
                value = std::clamp(value, 0, 100);
                if (lastProgress->exchange(value) != value) {
                    PostMessageW(
                        window, WM_APP_WORK_PROGRESS,
                        static_cast<WPARAM>(value),
                        static_cast<LPARAM>(WorkKind::Create));
                }
            };
            packMany(
                sources, archive, key, level, callback, challenge, minutes);
            result->ok = true;
            result->message = L"压缩包创建完成";
        } catch (const std::exception& error) {
            result->ok = false;
            result->message = ExceptionText(error);
        } catch (...) {
            result->ok = false;
            result->message = L"创建压缩包时发生未知错误。";
        }
        if (!PostMessageW(
                window, WM_APP_WORK_DONE,
                static_cast<WPARAM>(result->kind),
                reinterpret_cast<LPARAM>(result))) {
            delete result;
        }
    }).detach();
}

void MainWindow::FinishCreate(WorkResult* result) {
    createBusy_ = false;
    EnableWindow(GetDlgItem(hwnd_, ID_CREATE_SUBMIT), TRUE);
    SendMessageW(
        GetDlgItem(hwnd_, ID_CREATE_PROGRESS), PBM_SETPOS,
        result->ok ? 100 : 0, 0);
    if (!result->ok) {
        SetStatus(ID_CREATE_STATUS, L"创建失败：" + result->message);
        ShowError(L"创建压缩包失败", result->message);
        return;
    }

    SetStatus(
        ID_CREATE_STATUS,
        L"压缩包已保存到 " + result->archive.wstring());
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_TOKEN_KEY), result->key.wstring().c_str());
    ResetTokenCache();
    cachedAuthorization_.clear();
    SetWindowTextW(GetDlgItem(hwnd_, ID_TOKEN_AUTH), L"");
    EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_COPY), FALSE);
    EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_FILL), FALSE);
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE),
        result->archive.wstring().c_str());
    const fs::path output = result->archive.parent_path();
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_OUTPUT), output.wstring().c_str());
    outputTouched_ = false;
    OnTokenKeyChanged();
    OnUnpackArchiveChanged();
}

fs::path MainWindow::TokenKeyPath() const {
    return fs::path(
        Trim(GetControlText(GetDlgItem(hwnd_, ID_TOKEN_KEY))));
}

bool MainWindow::TokenKeyUsesChallenge() const {
    const fs::path path = TokenKeyPath();
    return !path.empty() && isChallengeKey(path);
}

void MainWindow::ApplyTokenModeLayout(bool challenge) {
    const bool visible = page_ == Page::Token;
    const int oldControls[] = {
        ID_TOKEN_FIRST + 1, ID_TOKEN_VALUE, ID_TOKEN_COUNTDOWN,
        ID_TOKEN_COPY, ID_TOKEN_FILL, ID_TOKEN_NOTICE,
        ID_TOKEN_FIRST + 2
    };
    const int challengeControls[] = {
        ID_TOKEN_REQUEST_LABEL, ID_TOKEN_REQUEST, ID_TOKEN_AUTHORIZE,
        ID_TOKEN_AUTH_LABEL, ID_TOKEN_AUTH, ID_TOKEN_AUTH_COPY,
        ID_TOKEN_AUTH_FILL, ID_TOKEN_CHALLENGE_NOTICE
    };
    for (int id : oldControls) {
        ShowWindow(
            GetDlgItem(hwnd_, id),
            visible && !challenge ? SW_SHOW : SW_HIDE);
    }
    for (int id : challengeControls) {
        ShowWindow(
            GetDlgItem(hwnd_, id),
            visible && challenge ? SW_SHOW : SW_HIDE);
    }
    ShowWindow(
        GetDlgItem(hwnd_, ID_TOKEN_STATUS), visible ? SW_SHOW : SW_HIDE);
}

void MainWindow::OnTokenKeyChanged() {
    ResetTokenCache();
    cachedAuthorization_.clear();
    SetWindowTextW(GetDlgItem(hwnd_, ID_TOKEN_AUTH), L"");
    EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_COPY), FALSE);
    EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_FILL), FALSE);

    const fs::path path = TokenKeyPath();
    const bool challenge = !path.empty() && isChallengeKey(path);
    ApplyTokenModeLayout(challenge);
    if (path.empty()) {
        SetWindowTextW(GetDlgItem(hwnd_, ID_TOKEN_VALUE), L"");
        SetWindowTextW(GetDlgItem(hwnd_, ID_TOKEN_COUNTDOWN), L"请选择私钥");
        SetStatus(ID_TOKEN_STATUS, L"请选择 .ckey 私钥文件。");
        return;
    }
    if (challenge) {
        SetStatus(
            ID_TOKEN_STATUS,
            L"已识别请求授权私钥。请粘贴接收方发来的 76 字符请求码。");
        return;
    }
    UpdateToken(true);
}

void MainWindow::ResetTokenCache() {
    cachedKey_.clear();
    cachedSlot_ = -1;
    cachedToken_.clear();
}

void MainWindow::UpdateToken(bool force) {
    if (TokenKeyUsesChallenge()) {
        return;
    }
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    const int64_t slot = now / 30;
    const int seconds = 30 - static_cast<int>(now % 30);
    HWND countdown = GetDlgItem(hwnd_, ID_TOKEN_COUNTDOWN);
    const std::wstring pathText =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_TOKEN_KEY)));
    if (pathText.empty()) {
        SetWindowTextW(GetDlgItem(hwnd_, ID_TOKEN_VALUE), L"");
        SetWindowTextW(countdown, L"请选择私钥");
        ResetTokenCache();
        return;
    }

    if (force || cachedKey_ != pathText || cachedSlot_ != slot ||
        cachedToken_.empty()) {
        try {
            const std::string tokenValue = token(fs::path(pathText), slot);
            cachedToken_ = Utf8ToWide(tokenValue);
            cachedKey_ = pathText;
            cachedSlot_ = slot;
            SetWindowTextW(
                GetDlgItem(hwnd_, ID_TOKEN_VALUE), cachedToken_.c_str());
            SetStatus(
                ID_TOKEN_STATUS,
                L"口令已更新，时间片 " + std::to_wstring(slot));
        } catch (const std::exception& error) {
            cachedKey_ = pathText;
            cachedSlot_ = slot;
            cachedToken_.clear();
            SetWindowTextW(
                GetDlgItem(hwnd_, ID_TOKEN_VALUE), L"读取失败");
            SetStatus(
                ID_TOKEN_STATUS,
                L"读取口令失败：" + ExceptionText(error));
        }
    }
    SetWindowTextW(
        countdown,
        (L"距刷新 " + std::to_wstring(seconds) + L" 秒").c_str());
}

void MainWindow::BrowseTokenKey() {
    fs::path selected;
    if (!OpenFileDialog(
            hwnd_, L"选择 ChronoZip 私钥",
            L"ChronoZip 私钥 (*.ckey)\0*.ckey\0所有文件 (*.*)\0*.*\0\0",
            L"ckey", TokenKeyPath(), &selected)) {
        return;
    }
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_TOKEN_KEY), selected.wstring().c_str());
    OnTokenKeyChanged();
}

void MainWindow::AuthorizeChallengeRequest() {
    const std::wstring pathText =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_TOKEN_KEY)));
    if (pathText.empty() || !isChallengeKey(fs::path(pathText))) {
        ShowError(
            L"私钥类型不匹配",
            L"请选择请求授权模式生成的 .ckey 私钥文件。");
        return;
    }
    const std::wstring requestText =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_TOKEN_REQUEST)));
    if (requestText.size() != 76) {
        ShowError(
            L"请求码格式不正确",
            L"请求码应为完整的 76 个字符，请让接收方重新复制。");
        return;
    }

    try {
        const std::string authorization = authorize(
            fs::path(pathText), WideToUtf8(requestText));
        cachedAuthorization_ = Utf8ToWide(authorization);
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_TOKEN_AUTH), cachedAuthorization_.c_str());
        EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_COPY), TRUE);
        EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_FILL), TRUE);
        SetStatus(
            ID_TOKEN_STATUS,
            L"授权码已签发。请先将私钥文件妥善保存在本机，再把授权码发给接收方。");
    } catch (const std::exception& error) {
        cachedAuthorization_.clear();
        SetWindowTextW(GetDlgItem(hwnd_, ID_TOKEN_AUTH), L"签发失败");
        EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_COPY), FALSE);
        EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_FILL), FALSE);
        SetStatus(
            ID_TOKEN_STATUS,
            L"签发失败：" + ExceptionText(error));
        ShowError(L"无法签发授权码", ExceptionText(error));
    }
}

void MainWindow::CopyChallengeAuthorization() {
    if (cachedAuthorization_.empty()) {
        SetStatus(ID_TOKEN_STATUS, L"当前没有可复制的授权码。");
        return;
    }
    if (CopyTextToClipboard(hwnd_, cachedAuthorization_)) {
        SetStatus(ID_TOKEN_STATUS, L"授权码已复制到剪贴板。");
    } else {
        SetStatus(ID_TOKEN_STATUS, L"无法访问剪贴板。");
    }
}

void MainWindow::FillUnpackWithChallengeAuthorization() {
    if (unpackBusy_) {
        MessageBoxW(
            hwnd_, L"解压处理中，不能修改当前授权码。",
            L"任务进行中", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (cachedAuthorization_.empty()) {
        SetStatus(ID_TOKEN_STATUS, L"请先签发授权码。");
        return;
    }
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_CODE), cachedAuthorization_.c_str());
    SwitchPage(Page::Unpack);
    SetStatus(
        ID_UNPACK_STATUS,
        CurrentUnpackUsesChallenge()
            ? L"授权码已填入，请确认输出位置后解压。"
            : L"授权码已填入，但当前不是请求授权压缩包。");
}

void MainWindow::CopyToken() {
    if (cachedToken_.empty()) {
        SetStatus(ID_TOKEN_STATUS, L"当前没有可复制的口令。");
        return;
    }
    if (CopyTextToClipboard(hwnd_, cachedToken_)) {
        SetStatus(ID_TOKEN_STATUS, L"口令已复制到剪贴板。");
    } else {
        SetStatus(ID_TOKEN_STATUS, L"无法访问剪贴板。");
    }
}

void MainWindow::FillUnpackWithToken() {
    if (unpackBusy_) {
        MessageBoxW(
            hwnd_, L"解压处理中，不能修改当前口令。",
            L"任务进行中", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (TokenKeyUsesChallenge()) {
        FillUnpackWithChallengeAuthorization();
        return;
    }
    if (cachedToken_.empty()) {
        SetStatus(ID_TOKEN_STATUS, L"当前没有可填入的口令。");
        MessageBoxW(
            hwnd_, L"请先选择一个有效的 .ckey 私钥。",
            L"没有可用口令", MB_OK | MB_ICONINFORMATION);
        return;
    }
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_CODE), cachedToken_.c_str());
    SwitchPage(Page::Unpack);
    SetStatus(
        ID_UNPACK_STATUS,
        CurrentUnpackUsesChallenge()
            ? L"时间口令已填入，但当前不是时间口令压缩包。"
            : L"时间口令已填入，请确认压缩包和输出位置。");
}

bool MainWindow::CurrentUnpackUsesChallenge() {
    fs::path archive(
        Trim(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE))));
    if (archive.empty()) {
        return false;
    }
    archive = WithDefaultExtension(archive, L".czip");
    try {
        return isChallengeArchive(archive);
    } catch (...) {
        return false;
    }
}

void MainWindow::ApplyUnpackModeLayout(bool challenge) {
    const bool visible = page_ == Page::Unpack;
    const int challengeControls[] = {
        ID_UNPACK_REQUEST_LABEL, ID_UNPACK_REQUEST,
        ID_UNPACK_REQUEST_ACTION, ID_UNPACK_REQUEST_COPY,
        ID_UNPACK_COUNTDOWN, ID_UNPACK_RESPONSE_LABEL
    };
    for (int id : challengeControls) {
        ShowWindow(
            GetDlgItem(hwnd_, id),
            visible && challenge ? SW_SHOW : SW_HIDE);
    }
    ShowWindow(
        GetDlgItem(hwnd_, ID_UNPACK_FIRST + 2),
        visible && !challenge ? SW_SHOW : SW_HIDE);
    int minutes = 5;
    if (challenge) {
        try {
            const fs::path archive = WithDefaultExtension(
                fs::path(Trim(GetControlText(
                    GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE)))),
                L".czip");
            minutes = requestMinutes(readOwner(archive));
        } catch (...) {
            minutes = 5;
        }
    }
    const std::wstring keyReference = challenge
        ? L"请求授权模式：请求码在本机与签发方之间传递，有效期 " +
            std::to_wstring(minutes) + L" 分钟。\r\n"
            L"解密方在等待授权期间不要关闭软件，也不要重新生成请求码，否则之前的授权码将无法使用。"
        : L"时间口令模式：直接输入当前时间口令，旧口令可能被重放。";
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_KEY_REF), keyReference.c_str());
}

void MainWindow::DestroyUnpackSession() {
    if (unpackBusy_) {
        return;
    }
    unpackSession_.clear();
    sessionArchive_.clear();
    cachedRequest_.clear();
    SetWindowTextW(GetDlgItem(hwnd_, ID_UNPACK_REQUEST), L"");
    SetWindowTextW(GetDlgItem(hwnd_, ID_UNPACK_CODE), L"");
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_REQUEST_ACTION), L"生成请求码");
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_COUNTDOWN), L"尚未生成请求码");
    EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_REQUEST_COPY), FALSE);
}

void MainWindow::GenerateChallengeRequest() {
    if (unpackBusy_) {
        return;
    }
    fs::path archive(
        Trim(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE))));
    archive = WithDefaultExtension(archive, L".czip");
    std::error_code archiveError;
    if (!fs::is_regular_file(archive, archiveError)) {
        ShowError(
            L"压缩包不存在",
            L"请先选择有效的请求授权压缩包。");
        return;
    }
    if (!CurrentUnpackUsesChallenge()) {
        ShowError(
            L"不是请求授权压缩包",
            L"当前压缩包使用时间口令模式，不需要生成请求码。");
        return;
    }
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE), archive.wstring().c_str());
    if (!outputTouched_) {
        const fs::path parent = archive.parent_path();
        if (!parent.empty()) {
            SetWindowTextW(
                GetDlgItem(hwnd_, ID_UNPACK_OUTPUT),
                parent.wstring().c_str());
        }
    }

    try {
        unpackSession_.clear();
        const std::string request =
            beginRequest(readOwner(archive), unpackSession_);
        cachedRequest_ = Utf8ToWide(request);
        sessionArchive_ = fs::absolute(archive).lexically_normal();
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_UNPACK_REQUEST), cachedRequest_.c_str());
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_UNPACK_REQUEST_ACTION), L"重新生成");
        SetWindowTextW(GetDlgItem(hwnd_, ID_UNPACK_CODE), L"");
        EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_REQUEST_COPY), TRUE);
        UpdateChallengeRequest();
        SetStatus(
            ID_UNPACK_STATUS,
            L"请求码已生成，请发送给私钥持有人签发授权码。");
    } catch (const std::exception& error) {
        DestroyUnpackSession();
        SetStatus(
            ID_UNPACK_STATUS,
            L"生成请求码失败：" + ExceptionText(error));
        ShowError(L"无法生成请求码", ExceptionText(error));
    }
}

void MainWindow::CopyChallengeRequest() {
    if (cachedRequest_.empty()) {
        SetStatus(ID_UNPACK_STATUS, L"请先生成请求码。");
        return;
    }
    if (CopyTextToClipboard(hwnd_, cachedRequest_)) {
        SetStatus(ID_UNPACK_STATUS, L"请求码已复制到剪贴板。");
    } else {
        SetStatus(ID_UNPACK_STATUS, L"无法访问剪贴板。");
    }
}

void MainWindow::UpdateChallengeRequest() {
    if (unpackBusy_) return;
    if (cachedRequest_.empty()) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now > unpackSession_.expires) {
        if (!unpackBusy_) {
            DestroyUnpackSession();
            SetStatus(
                ID_UNPACK_STATUS,
                L"请求码已过期，请重新生成。");
        }
        return;
    }
    const auto remaining = std::chrono::ceil<std::chrono::seconds>(
        unpackSession_.expires - now);
    const int total = static_cast<int>(remaining.count());
    const int hours = total / 3600;
    const int minutes = (total % 3600) / 60;
    const int seconds = total % 60;
    std::wstring text = L"请求码有效期 ";
    if (hours > 0) {
        text += std::wstring(hours < 10 ? L"0" : L"") +
            std::to_wstring(hours) + L":";
    }
    text += std::wstring(minutes < 10 ? L"0" : L"") +
        std::to_wstring(minutes) + L":" +
        std::wstring(seconds < 10 ? L"0" : L"") + std::to_wstring(seconds);
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_COUNTDOWN), text.c_str());
}

void MainWindow::OnUnpackArchiveChanged() {
    if (unpackBusy_) {
        return;
    }
    if (!outputTouched_) {
        const fs::path archive(
            Trim(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE))));
        const fs::path parent = archive.parent_path();
        if (!parent.empty()) {
            SetWindowTextW(
                GetDlgItem(hwnd_, ID_UNPACK_OUTPUT),
                parent.wstring().c_str());
        }
    }
    const fs::path archive(
        Trim(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE))));
    const fs::path normalized = archive.empty()
        ? fs::path{}
        : fs::absolute(archive).lexically_normal();
    if (!sessionArchive_.empty() && sessionArchive_ != normalized) {
        DestroyUnpackSession();
    }
    const bool challenge = CurrentUnpackUsesChallenge();
    ApplyUnpackModeLayout(challenge);
    if (archive.empty()) {
        SetStatus(ID_UNPACK_STATUS, L"请选择压缩包。");
    } else if (challenge) {
        SetStatus(
            ID_UNPACK_STATUS,
            cachedRequest_.empty()
                ? L"请求授权包已识别。请先生成请求码。"
                : L"请求授权包已识别，请粘贴授权码后解压。");
    } else {
        SetStatus(
            ID_UNPACK_STATUS,
            L"时间口令包已识别，请输入当前时间口令。");
    }
}

void MainWindow::OnUnpackOutputChanged() {
    if (GetFocus() == GetDlgItem(hwnd_, ID_UNPACK_OUTPUT)) {
        outputTouched_ = true;
    }
}

void MainWindow::BrowseUnpackArchive() {
    fs::path selected;
    if (!OpenFileDialog(
            hwnd_, L"选择 ChronoZip 压缩包",
            L"ChronoZip 压缩包 (*.czip)\0*.czip\0所有文件 (*.*)\0*.*\0\0",
            L"czip",
            fs::path(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE))),
            &selected)) {
        return;
    }
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE), selected.wstring().c_str());
    outputTouched_ = false;
    OnUnpackArchiveChanged();
}

void MainWindow::BrowseUnpackOutput() {
    fs::path selected;
    if (!BrowseForFolder(hwnd_, L"选择解压输出父目录", &selected)) {
        return;
    }
    outputTouched_ = true;
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_OUTPUT), selected.wstring().c_str());
}

void MainWindow::SetSessionControlsEnabled(bool enabled) {
    const int controls[] = {
        ID_UNPACK_ARCHIVE, ID_UNPACK_ARCHIVE_BROWSE,
        ID_UNPACK_REQUEST_ACTION, ID_UNPACK_REQUEST_COPY,
        ID_UNPACK_CODE
    };
    for (int id : controls) {
        EnableWindow(GetDlgItem(hwnd_, id), enabled ? TRUE : FALSE);
    }
}

void MainWindow::StartUnpack() {
    if (unpackBusy_) {
        return;
    }
    fs::path archive(
        Trim(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE))));
    if (archive.empty()) {
        ShowError(L"缺少压缩包", L"请选择要解压的 .czip 文件。");
        return;
    }
    archive = WithDefaultExtension(archive, L".czip");
    std::error_code archiveError;
    if (!fs::is_regular_file(archive, archiveError)) {
        ShowError(
            L"压缩包不存在",
            L"请确认所选 .czip 文件仍然存在且可访问。");
        return;
    }
    const bool challenge = CurrentUnpackUsesChallenge();
    const std::wstring codeText =
        Trim(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_CODE)));
    if (codeText.empty()) {
        ShowError(
            challenge ? L"缺少授权码" : L"缺少时间口令",
            challenge
                ? L"请粘贴签发方发来的 80 字符授权码。"
                : L"请输入当前时间口令，或在“签发口令”页生成并填入。");
        return;
    }
    const fs::path normalizedArchive =
        fs::absolute(archive).lexically_normal();
    if (challenge) {
        if (cachedRequest_.empty() ||
            sessionArchive_ != normalizedArchive) {
            ShowError(
                L"请求会话无效",
                L"请先为当前压缩包生成请求码。");
            return;
        }
        if (std::chrono::steady_clock::now() > unpackSession_.expires) {
            DestroyUnpackSession();
            ShowError(
                L"请求码已过期",
                L"请重新生成请求码，再向私钥持有人请求授权码。");
            return;
        }
    }
    fs::path parent(
        Trim(GetControlText(GetDlgItem(hwnd_, ID_UNPACK_OUTPUT))));
    if (parent.empty()) {
        ShowError(L"缺少输出目录", L"请选择解压输出的父目录。");
        return;
    }
    std::error_code directoryCheck;
    fs::create_directories(parent, directoryCheck);
    if (directoryCheck) {
        ShowError(
            L"无法创建输出目录",
            L"无法创建：" + parent.wstring() + L"\n\n" +
                Utf8ToWide(directoryCheck.message()));
        return;
    }
    const fs::path target = UniqueUnpackTarget(parent, archive);
    std::error_code existsError;
    if (fs::exists(target, existsError)) {
        ShowError(
            L"目标目录已存在",
            L"请重新确认输出位置，程序不会覆盖已有目录。");
        return;
    }

    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_ARCHIVE), archive.wstring().c_str());
    SetWindowTextW(
        GetDlgItem(hwnd_, ID_UNPACK_OUTPUT), parent.wstring().c_str());
    unpackBusy_ = true;
    EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_SUBMIT), FALSE);
    EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_OPEN), FALSE);
    SetSessionControlsEnabled(false);
    SendMessageW(GetDlgItem(hwnd_, ID_UNPACK_PROGRESS), PBM_SETPOS, 0, 0);
    SetStatus(ID_UNPACK_STATUS, L"正在准备解压任务…");

    HWND window = hwnd_;
    const std::string code = WideToUtf8(codeText);
    auto lastProgress = std::make_shared<std::atomic<int>>(-1);
    std::thread([=, this]() {
        auto* result = new WorkResult{};
        result->kind = WorkKind::Unpack;
        result->archive = archive;
        result->target = target;
        result->challenge = challenge;
        try {
            Progress callback = [window, lastProgress](int value) {
                value = std::clamp(value, 0, 100);
                if (lastProgress->exchange(value) != value) {
                    PostMessageW(
                        window, WM_APP_WORK_PROGRESS,
                        static_cast<WPARAM>(value),
                        static_cast<LPARAM>(WorkKind::Unpack));
                }
            };
            Session* session = challenge ? &unpackSession_ : nullptr;
            unpack(archive, target, code, callback, session);
            result->ok = true;
            result->message = L"解压完成";
        } catch (const std::exception& error) {
            result->ok = false;
            result->message = ExceptionText(error);
        } catch (...) {
            result->ok = false;
            result->message = L"解压时发生未知错误。";
        }
        if (!PostMessageW(
                window, WM_APP_WORK_DONE,
                static_cast<WPARAM>(result->kind),
                reinterpret_cast<LPARAM>(result))) {
            delete result;
        }
    }).detach();
}

void MainWindow::FinishUnpack(WorkResult* result) {
    unpackBusy_ = false;
    EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_SUBMIT), TRUE);
    SetSessionControlsEnabled(true);
    SendMessageW(
        GetDlgItem(hwnd_, ID_UNPACK_PROGRESS), PBM_SETPOS,
        result->ok ? 100 : 0, 0);
    if (!result->ok) {
        SetStatus(ID_UNPACK_STATUS, L"解压失败：" + result->message);
        ShowError(L"解压失败", result->message);
        EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_OPEN), FALSE);
        UpdateChallengeRequest();
        return;
    }
    if (result->challenge) {
        sessionArchive_.clear();
        cachedRequest_.clear();
        SetWindowTextW(GetDlgItem(hwnd_, ID_UNPACK_REQUEST), L"");
        SetWindowTextW(GetDlgItem(hwnd_, ID_UNPACK_CODE), L"");
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_UNPACK_REQUEST_ACTION), L"生成请求码");
        SetWindowTextW(
            GetDlgItem(hwnd_, ID_UNPACK_COUNTDOWN), L"请求已完成");
        EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_REQUEST_COPY), FALSE);
    }
    lastUnpackedTarget_ = result->target;
    SetStatus(
        ID_UNPACK_STATUS,
        L"解压完成，内容位于 " + result->target.wstring());
    EnableWindow(GetDlgItem(hwnd_, ID_UNPACK_OPEN), TRUE);
}

void MainWindow::OpenLastUnpackedLocation() {
    if (lastUnpackedTarget_.empty()) {
        return;
    }
    const HINSTANCE result = ShellExecuteW(
        hwnd_, L"open", lastUnpackedTarget_.c_str(),
        nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(result) <= 32) {
        ShowError(L"无法打开位置", L"资源管理器未能打开解压目录。");
    }
}

void MainWindow::OnCommand(WPARAM wParam) {
    const int id = LOWORD(wParam);
    const int notification = HIWORD(wParam);
    if (notification == BN_CLICKED) {
        switch (id) {
        case ID_NAV_CREATE:
            SwitchPage(Page::Create);
            return;
        case ID_NAV_TOKEN:
            SwitchPage(Page::Token);
            UpdateToken();
            return;
        case ID_NAV_UNPACK:
            SwitchPage(Page::Unpack);
            return;
        case ID_CREATE_SOURCE_FILE:
            BrowseCreateSourceFile();
            return;
        case ID_CREATE_SOURCE_FOLDER:
            BrowseCreateSourceFolder();
            return;
        case ID_CREATE_ARCHIVE_BROWSE:
            BrowseCreateArchive();
            return;
        case ID_CREATE_KEY_BROWSE:
            BrowseCreateKey();
            return;
        case ID_CREATE_SUBMIT:
            StartCreate();
            return;
        case ID_TOKEN_KEY_BROWSE:
            BrowseTokenKey();
            return;
        case ID_TOKEN_COPY:
            CopyToken();
            return;
        case ID_TOKEN_FILL:
            FillUnpackWithToken();
            return;
        case ID_TOKEN_AUTHORIZE:
            AuthorizeChallengeRequest();
            return;
        case ID_TOKEN_AUTH_COPY:
            CopyChallengeAuthorization();
            return;
        case ID_TOKEN_AUTH_FILL:
            FillUnpackWithChallengeAuthorization();
            return;
        case ID_UNPACK_ARCHIVE_BROWSE:
            BrowseUnpackArchive();
            return;
        case ID_UNPACK_OUTPUT_BROWSE:
            BrowseUnpackOutput();
            return;
        case ID_UNPACK_REQUEST_ACTION:
            GenerateChallengeRequest();
            return;
        case ID_UNPACK_REQUEST_COPY:
            CopyChallengeRequest();
            return;
        case ID_UNPACK_SUBMIT:
            StartUnpack();
            return;
        case ID_UNPACK_OPEN:
            OpenLastUnpackedLocation();
            return;
        default:
            return;
        }
    }
    if (notification == EN_CHANGE || notification == CBN_SELCHANGE) {
        if (id >= ID_CREATE_FIRST && id <= ID_CREATE_LAST) {
            OnCreateFieldChanged(id);
        } else if (id == ID_TOKEN_KEY) {
            OnTokenKeyChanged();
        } else if (id == ID_TOKEN_REQUEST) {
            cachedAuthorization_.clear();
            SetWindowTextW(GetDlgItem(hwnd_, ID_TOKEN_AUTH), L"");
            EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_COPY), FALSE);
            EnableWindow(GetDlgItem(hwnd_, ID_TOKEN_AUTH_FILL), FALSE);
            SetStatus(
                ID_TOKEN_STATUS,
                L"请粘贴完整的 76 字符请求码后签发授权码。");
        } else if (id == ID_UNPACK_ARCHIVE) {
            OnUnpackArchiveChanged();
        } else if (id == ID_UNPACK_OUTPUT) {
            OnUnpackOutputChanged();
        }
    }
}

LRESULT MainWindow::WindowProc(
    UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_CREATE:
        if (!InitializeControls()) {
            return -1;
        }
        SetTimer(hwnd_, kTokenTimer, 500, nullptr);
        return 0;

    case WM_SIZE:
        Layout();
        InvalidateRect(hwnd_, nullptr, FALSE);
        return 0;

    case WM_DPICHANGED: {
        dpi_ = FitDpi(HIWORD(wParam));
        if (dpi_ == 0) {
            dpi_ = FitDpi(GetWindowDpiCompat(hwnd_));
        }
        DeleteGdiObjects();
        CreateGdiObjects();
        CreateFonts();
        ApplyAllFonts();
        const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
        SetWindowPos(
            hwnd_, nullptr, suggested->left, suggested->top,
            suggested->right - suggested->left,
            suggested->bottom - suggested->top,
            SWP_NOZORDER | SWP_NOACTIVATE);
        Layout();
        InvalidateRect(hwnd_, nullptr, TRUE);
        return 0;
    }

    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
        info->ptMinTrackSize.x = Scale(940);
        info->ptMinTrackSize.y = Scale(720);
        return 0;
    }

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT:
        PaintWindow(hwnd_);
        return 0;

    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wParam);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(44, 67, 74));
        return reinterpret_cast<LRESULT>(cardBrush_);
    }

    case WM_CTLCOLOREDIT: {
        HDC dc = reinterpret_cast<HDC>(wParam);
        SetBkColor(dc, RGB(255, 255, 255));
        SetTextColor(dc, RGB(24, 49, 57));
        return reinterpret_cast<LRESULT>(cardBrush_);
    }

    case WM_DRAWITEM: {
        const auto* item = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
        if (item != nullptr && item->CtlType == ODT_BUTTON) {
            DrawOwnerButton(*item);
            return TRUE;
        }
        break;
    }

    case WM_COMMAND:
        OnCommand(wParam);
        return 0;

    case WM_DROPFILES: {
        const HDROP drop = reinterpret_cast<HDROP>(wParam);
        const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
        std::vector<Path> paths;
        paths.reserve(count);
        for (UINT index = 0; index < count; ++index) {
            const UINT length = DragQueryFileW(drop, index, nullptr, 0);
            if (length == 0) {
                continue;
            }
            std::wstring path(static_cast<size_t>(length) + 1, L'\0');
            const UINT copied =
                DragQueryFileW(drop, index, path.data(), length + 1);
            if (copied > 0) {
                paths.emplace_back(path.data());
            }
        }
        DragFinish(drop);
        if (!paths.empty()) {
            SetCreateSources(paths);
            SwitchPage(Page::Create);
        }
        return 0;
    }

    case WM_TIMER:
        if (wParam == kTokenTimer) {
            UpdateToken();
            UpdateChallengeRequest();
            return 0;
        }
        break;

    case WM_APP_WORK_PROGRESS: {
        const int value = static_cast<int>(wParam);
        const auto kind = static_cast<WorkKind>(lParam);
        if (kind == WorkKind::Create && createBusy_) {
            SendMessageW(
                GetDlgItem(hwnd_, ID_CREATE_PROGRESS),
                PBM_SETPOS, static_cast<WPARAM>(value), 0);
            SetStatus(
                ID_CREATE_STATUS,
                L"正在创建压缩包… " + Number(value) + L"%");
        } else if (kind == WorkKind::Unpack && unpackBusy_) {
            SendMessageW(
                GetDlgItem(hwnd_, ID_UNPACK_PROGRESS),
                PBM_SETPOS, static_cast<WPARAM>(value), 0);
            SetStatus(
                ID_UNPACK_STATUS,
                L"正在解压… " + Number(value) + L"%");
        }
        return 0;
    }

    case WM_APP_WORK_DONE: {
        auto* result = reinterpret_cast<WorkResult*>(lParam);
        if (result == nullptr) {
            return 0;
        }
        if (result->kind == WorkKind::Create) {
            FinishCreate(result);
        } else {
            FinishUnpack(result);
        }
        delete result;
        return 0;
    }

    case WM_CLOSE:
        if (createBusy_ || unpackBusy_) {
            MessageBoxW(
                hwnd_, L"文件任务正在处理，请等待完成后再关闭窗口。",
                L"任务进行中", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        unpackSession_.clear();
        DestroyWindow(hwnd_);
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd_, kTokenTimer);
        unpackSession_.clear();
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd_, message, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(
    HINSTANCE instance, HINSTANCE, PWSTR, int showCommand) {
    EnablePerMonitorDpiAwareness();

    INITCOMMONCONTROLSEX commonControls{};
    commonControls.dwSize = sizeof(commonControls);
    commonControls.dwICC = ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&commonControls);

    const HRESULT comResult = CoInitializeEx(
        nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    bool shellDrop = false;
    int argumentCount = 0;
    LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argumentCount);
    if (arguments != nullptr) {
        if (argumentCount > 1 && std::wstring(arguments[1]) == L"--shell-drop") {
            shellDrop = true;
        }
        LocalFree(arguments);
    }
    std::vector<Path> shellPaths;
    if (shellDrop) {
        if (FAILED(comResult)) {
            return 1;
        }
        if (!receiveShellSelection(shellPaths)) {
            CoUninitialize();
            return 0;
        }
    }

    MainWindow mainWindow(instance);
    if (!mainWindow.Create(showCommand)) {
        MessageBoxW(
            nullptr, L"无法创建 ChronoZip 主窗口。",
            L"ChronoZip", MB_OK | MB_ICONERROR);
        if (SUCCEEDED(comResult)) {
            CoUninitialize();
        }
        return 1;
    }
    StartupRequest startupRequest;
    if (shellDrop) {
        startupRequest.mode = StartupMode::Pack;
        startupRequest.paths = std::move(shellPaths);
    } else {
        startupRequest = ParseStartupRequest();
    }
    mainWindow.ApplyStartupRequest(startupRequest);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(mainWindow.WindowHandle(), &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }

    if (SUCCEEDED(comResult)) {
        CoUninitialize();
    }
    return static_cast<int>(message.wParam);
}









