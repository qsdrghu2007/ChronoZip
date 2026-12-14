#include <windows.h>
#include <ole2.h>
#include <shellapi.h>
#include <shobjidl.h>

#include <filesystem>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr GUID kDropTargetClsid{
    0x6B75C912,
    0x0251,
    0x42B3,
    {0x86, 0x3C, 0x6B, 0x6E, 0x6E, 0xBD, 0xB7, 0x03}};

constexpr ULONGLONG kShellDropTimeoutMs = 3000;

struct ReceiverState {
    bool finished = false;
    bool accepted = false;
    std::vector<std::filesystem::path> paths;
};

struct StgMediumGuard {
    STGMEDIUM* value;

    ~StgMediumGuard() {
        ReleaseStgMedium(value);
    }
};

struct GlobalLockGuard {
    HGLOBAL handle;

    ~GlobalLockGuard() {
        GlobalUnlock(handle);
    }
};

struct ComGuard {
    IUnknown* value;

    ~ComGuard() {
        if (value != nullptr) {
            value->Release();
        }
    }
};

struct CoTaskMemGuard {
    PWSTR value;

    ~CoTaskMemGuard() {
        if (value != nullptr) {
            CoTaskMemFree(value);
        }
    }
};

bool appendAbsolutePath(
    const wchar_t* value, std::vector<std::filesystem::path>& paths) {
    if (value == nullptr || value[0] == L'\0') {
        return false;
    }
    std::filesystem::path path(value);
    if (!path.is_absolute()) {
        return false;
    }
    paths.emplace_back(std::move(path));
    return true;
}

HRESULT extractHDropPaths(
    IDataObject* dataObject, std::vector<std::filesystem::path>& paths) {
    paths.clear();

    FORMATETC format{};
    format.cfFormat = CF_HDROP;
    format.dwAspect = DVASPECT_CONTENT;
    format.lindex = -1;
    format.tymed = TYMED_HGLOBAL;

    STGMEDIUM medium{};
    const HRESULT dataResult = dataObject->GetData(&format, &medium);
    if (FAILED(dataResult)) {
        return dataResult == E_OUTOFMEMORY ? dataResult : S_FALSE;
    }
    StgMediumGuard mediumGuard{&medium};

    if (medium.tymed != TYMED_HGLOBAL || medium.hGlobal == nullptr) {
        return S_FALSE;
    }

    HDROP drop = static_cast<HDROP>(GlobalLock(medium.hGlobal));
    if (drop == nullptr) {
        return S_FALSE;
    }
    GlobalLockGuard lockGuard{medium.hGlobal};

    const UINT count = DragQueryFileW(drop, 0xFFFFFFFFu, nullptr, 0);
    for (UINT index = 0; index < count; ++index) {
        const UINT length = DragQueryFileW(drop, index, nullptr, 0);
        if (length == 0) {
            continue;
        }
        std::wstring value(static_cast<size_t>(length) + 1, L'\0');
        const UINT copied =
            DragQueryFileW(drop, index, value.data(), length + 1);
        if (copied == 0) {
            continue;
        }
        value.resize(copied);
        appendAbsolutePath(value.c_str(), paths);
    }

    return paths.empty() ? S_FALSE : S_OK;
}

HRESULT extractShellItemPaths(
    IDataObject* dataObject, std::vector<std::filesystem::path>& paths) {
    paths.clear();

    IShellItemArray* itemArray = nullptr;
    const HRESULT arrayResult = SHCreateShellItemArrayFromDataObject(
        dataObject, IID_IShellItemArray, reinterpret_cast<void**>(&itemArray));
    if (FAILED(arrayResult) || itemArray == nullptr) {
        return arrayResult == E_OUTOFMEMORY ? arrayResult : S_FALSE;
    }
    ComGuard arrayGuard{itemArray};

    IEnumShellItems* enumerator = nullptr;
    const HRESULT enumResult = itemArray->EnumItems(&enumerator);
    if (FAILED(enumResult) || enumerator == nullptr) {
        return enumResult == E_OUTOFMEMORY ? enumResult : S_FALSE;
    }
    ComGuard enumeratorGuard{enumerator};

    for (;;) {
        IShellItem* item = nullptr;
        const HRESULT nextResult = enumerator->Next(1, &item, nullptr);
        if (nextResult != S_OK) {
            return nextResult == E_OUTOFMEMORY ? nextResult
                                               : (paths.empty() ? S_FALSE : S_OK);
        }
        if (item == nullptr) {
            continue;
        }
        ComGuard itemGuard{item};

        PWSTR displayName = nullptr;
        if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &displayName)) &&
            displayName != nullptr) {
            CoTaskMemGuard nameGuard{displayName};
            appendAbsolutePath(displayName, paths);
        }
    }
}

HRESULT extractPaths(
    IDataObject* dataObject, std::vector<std::filesystem::path>& paths) {
    try {
        HRESULT result = extractHDropPaths(dataObject, paths);
        if (result == S_OK || result == E_OUTOFMEMORY) {
            return result;
        }

        result = extractShellItemPaths(dataObject, paths);
        if (result == S_OK || result == E_OUTOFMEMORY) {
            return result;
        }

        paths.clear();
        return S_FALSE;
    } catch (const std::bad_alloc&) {
        paths.clear();
        return E_OUTOFMEMORY;
    } catch (...) {
        paths.clear();
        return E_FAIL;
    }
}

class DropTarget final : public IDropTarget {
public:
    explicit DropTarget(std::shared_ptr<ReceiverState> state)
        : state_(std::move(state)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(
        REFIID riid, void** object) override {
        if (object == nullptr) {
            return E_POINTER;
        }
        *object = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, IID_IDropTarget)) {
            *object = static_cast<IDropTarget*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&references_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const LONG remaining = InterlockedDecrement(&references_);
        if (remaining == 0) {
            delete this;
        }
        return static_cast<ULONG>(remaining);
    }

    HRESULT STDMETHODCALLTYPE DragEnter(
        IDataObject* dataObject,
        DWORD,
        POINTL,
        DWORD* effect) override {
        if (effect == nullptr) {
            return E_POINTER;
        }
        if (dataObject == nullptr) {
            *effect = DROPEFFECT_NONE;
            return E_INVALIDARG;
        }
        *effect = DROPEFFECT_COPY;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DragOver(DWORD, POINTL, DWORD* effect) override {
        if (effect == nullptr) {
            return E_POINTER;
        }
        *effect = DROPEFFECT_COPY;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DragLeave() override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Drop(
        IDataObject* dataObject,
        DWORD,
        POINTL,
        DWORD* effect) override {
        if (effect == nullptr) {
            state_->finished = true;
            state_->accepted = false;
            return E_POINTER;
        }
        if (state_->finished) {
            *effect = DROPEFFECT_NONE;
            return S_OK;
        }
        if (dataObject == nullptr) {
            *effect = DROPEFFECT_NONE;
            state_->finished = true;
            state_->accepted = false;
            return E_INVALIDARG;
        }

        std::vector<std::filesystem::path> extracted;
        const HRESULT result = extractPaths(dataObject, extracted);
        state_->finished = true;
        if (result == S_OK && !extracted.empty()) {
            state_->paths = std::move(extracted);
            state_->accepted = true;
            *effect = DROPEFFECT_COPY;
            return S_OK;
        }

        state_->accepted = false;
        *effect = DROPEFFECT_NONE;
        return result == E_OUTOFMEMORY ? E_OUTOFMEMORY : S_OK;
    }

private:
    ~DropTarget() = default;

    LONG references_ = 1;
    std::shared_ptr<ReceiverState> state_;
};

class DropTargetFactory final : public IClassFactory {
public:
    explicit DropTargetFactory(std::shared_ptr<ReceiverState> state)
        : state_(std::move(state)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(
        REFIID riid, void** object) override {
        if (object == nullptr) {
            return E_POINTER;
        }
        *object = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, IID_IClassFactory)) {
            *object = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&references_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const LONG remaining = InterlockedDecrement(&references_);
        if (remaining == 0) {
            delete this;
        }
        return static_cast<ULONG>(remaining);
    }

    HRESULT STDMETHODCALLTYPE CreateInstance(
        IUnknown* outer, REFIID riid, void** object) override {
        if (object == nullptr) {
            return E_POINTER;
        }
        *object = nullptr;
        if (outer != nullptr) {
            return CLASS_E_NOAGGREGATION;
        }

        DropTarget* target = new (std::nothrow) DropTarget(state_);
        if (target == nullptr) {
            return E_OUTOFMEMORY;
        }
        const HRESULT result = target->QueryInterface(riid, object);
        target->Release();
        return result;
    }

    HRESULT STDMETHODCALLTYPE LockServer(BOOL) override {
        return S_OK;
    }

private:
    ~DropTargetFactory() = default;

    LONG references_ = 1;
    std::shared_ptr<ReceiverState> state_;
};

void pumpUntilFinished(const std::shared_ptr<ReceiverState>& state) {
    const ULONGLONG deadline = GetTickCount64() + kShellDropTimeoutMs;
    MSG message{};

    while (!state->finished) {
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            if (message.message == WM_QUIT) {
                PostQuitMessage(static_cast<int>(message.wParam));
                return;
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
            if (state->finished) {
                return;
            }
        }

        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            return;
        }
        const ULONGLONG remaining = deadline - now;
        const DWORD waitMs =
            remaining > 100 ? 100u : static_cast<DWORD>(remaining);
        MsgWaitForMultipleObjectsEx(
            0, nullptr, waitMs, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
    }
}

}  // namespace

bool receiveShellSelection(std::vector<std::filesystem::path>& paths) {
    paths.clear();

    std::shared_ptr<ReceiverState> state;
    try {
        state = std::make_shared<ReceiverState>();
    } catch (const std::bad_alloc&) {
        return false;
    }

    MSG pendingMessage{};
    PeekMessageW(&pendingMessage, nullptr, 0, 0, PM_NOREMOVE);

    DropTargetFactory* factory =
        new (std::nothrow) DropTargetFactory(state);
    if (factory == nullptr) {
        return false;
    }

    DWORD cookie = 0;
    const HRESULT result = CoRegisterClassObject(
        kDropTargetClsid,
        static_cast<IClassFactory*>(factory),
        CLSCTX_LOCAL_SERVER,
        REGCLS_SINGLEUSE,
        &cookie);
    if (FAILED(result)) {
        factory->Release();
        return false;
    }

    pumpUntilFinished(state);
    CoRevokeClassObject(cookie);
    factory->Release();

    if (!state->finished || !state->accepted || state->paths.empty()) {
        return false;
    }
    paths = std::move(state->paths);
    return !paths.empty();
}
