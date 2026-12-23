#include <windows.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <shlwapi.h>
#include <wrl.h>
#include "WebView2.h"
#include "BrseCryptoEngine.hpp"
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

using namespace Microsoft::WRL;

static ComPtr<ICoreWebView2Controller> g_controller;
static ComPtr<ICoreWebView2> g_webview;

static std::string toUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string out(sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

static std::wstring toWide(const std::string& s) {
    if (s.empty()) return L"";
    int sz = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(sz, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), sz);
    return out;
}

static std::string jsonEscape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b"; break;
            case '\f': o << "\\f"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    o << buf;
                } else {
                    o << c;
                }
        }
    }
    return o.str();
}

static std::string extractJsonString(const std::string& json, const std::string& key) {
    std::string token = "\"" + key + "\":";
    auto pos = json.find(token);
    if (pos == std::string::npos) return "";
    pos += token.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
    if (pos >= json.size() || json[pos] != '"') return "";
    ++pos;
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            if (esc == 'n') out.push_back('\n');
            else if (esc == 'r') out.push_back('\r');
            else if (esc == 't') out.push_back('\t');
            else out.push_back(esc);
        } else if (c == '"') {
            break;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

static std::string readFileBase64(const std::wstring& path, std::string& outName, size_t& outSize) {
    wchar_t* fn = PathFindFileNameW(path.c_str());
    outName = toUtf8(fn ? fn : L"anexo.bin");

    std::ifstream f(path, std::ios::binary);
    if (!f) return "";
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    outSize = buf.size();
    if (buf.empty()) return "";

    DWORD b64Len = 0;
    CryptBinaryToStringA(buf.data(), static_cast<DWORD>(buf.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &b64Len);
    std::string b64(b64Len, '\0');
    CryptBinaryToStringA(buf.data(), static_cast<DWORD>(buf.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64.data(), &b64Len);
    if (!b64.empty() && b64.back() == '\0') b64.pop_back();
    return b64;
}

static void handleBridgeMessage(HWND hwnd, const std::string& msg) {
    std::string id = extractJsonString(msg, "id");
    std::string cmd = extractJsonString(msg, "cmd");
    std::string response;

    if (cmd == "encrypt") {
        std::string text = extractJsonString(msg, "text");
        std::string roomId = extractJsonString(msg, "roomId");
        std::string cipher = brse::CryptoEngine::encryptBrsePayload(text, roomId);
        response = "{\"id\":\"" + jsonEscape(id) + "\",\"result\":\"" + jsonEscape(cipher) + "\"}";
    } else if (cmd == "decrypt") {
        std::string text = extractJsonString(msg, "text");
        std::string roomId = extractJsonString(msg, "roomId");
        auto dec = brse::CryptoEngine::decryptBrsePayload(text, roomId);
        response = "{\"id\":\"" + jsonEscape(id) + "\",\"text\":\"" + jsonEscape(dec.text) + "\",\"encrypted\":" + (dec.encrypted ? "true" : "false") + "}";
    } else if (cmd == "uuid") {
        response = "{\"id\":\"" + jsonEscape(id) + "\",\"result\":\"" + brse::CryptoEngine::generateUuidV4() + "\"}";
    } else if (cmd == "sha256") {
        std::string text = extractJsonString(msg, "text");
        response = "{\"id\":\"" + jsonEscape(id) + "\",\"result\":\"" + brse::CryptoEngine::sha256Hex(text) + "\"}";
    } else if (cmd == "normalizeAlias") {
        std::string text = extractJsonString(msg, "text");
        response = "{\"id\":\"" + jsonEscape(id) + "\",\"result\":\"" + jsonEscape(brse::CryptoEngine::normalizeAlias(text)) + "\"}";
    } else if (cmd == "setTheme") {
        std::string dark = extractJsonString(msg, "dark");
        BOOL isDark = (dark == "1" || dark == "true") ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, 20, &isDark, sizeof(isDark));
        response = "{\"id\":\"" + jsonEscape(id) + "\",\"ok\":true}";
    } else if (cmd == "pickFile") {
        wchar_t fileBuf[MAX_PATH] = {0};
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd;
        ofn.lpstrFile = fileBuf;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrFilter = L"Todos os Arquivos\0*.*\0";
        ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;
        if (GetOpenFileNameW(&ofn)) {
            std::string fname;
            size_t fsize = 0;
            std::string b64 = readFileBase64(fileBuf, fname, fsize);
            response = "{\"id\":\"" + jsonEscape(id) + "\",\"name\":\"" + jsonEscape(fname) + "\",\"size\":" + std::to_string(fsize) + ",\"base64\":\"" + b64 + "\"}";
        } else {
            response = "{\"id\":\"" + jsonEscape(id) + "\",\"canceled\":true}";
        }
    }

    if (g_webview && !response.empty()) {
        g_webview->PostWebMessageAsJson(toWide(response).c_str());
    }
}

static std::wstring loadEmbeddedUiHtml(HINSTANCE hInst) {
    HRSRC hRes = FindResourceW(hInst, MAKEINTRESOURCEW(102), MAKEINTRESOURCEW(10));
    if (!hRes) return L"";
    HGLOBAL hData = LoadResource(hInst, hRes);
    if (!hData) return L"";
    DWORD sz = SizeofResource(hInst, hRes);
    const char* ptr = static_cast<const char*>(LockResource(hData));
    if (!ptr || sz == 0) return L"";
    return toWide(std::string(ptr, sz));
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_SIZE:
            if (g_controller) {
                RECT bounds;
                GetClientRect(hwnd, &bounds);
                g_controller->put_Bounds(bounds);
            }
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    const wchar_t CLASS_NAME[] = L"BRSEMessengerWinClass";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.lpszClassName = CLASS_NAME;
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0, CLASS_NAME, L"BRSE Messenger - C++23 Nativo (AES-256-GCM)",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1240, 780,
        nullptr, nullptr, hInstance, nullptr
    );

    ShowWindow(hwnd, nCmdShow);

    std::wstring embeddedHtml = loadEmbeddedUiHtml(hInstance);
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    PathRemoveFileSpecW(exePath);
    std::wstring uiUrl = std::wstring(L"file:///") + exePath + L"\\ui.html";
    for (auto& ch : uiUrl) if (ch == L'\\') ch = L'/';

    CreateCoreWebView2EnvironmentWithOptions(nullptr, nullptr, nullptr,
        Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
            [hwnd, uiUrl, embeddedHtml](HRESULT, ICoreWebView2Environment* env) -> HRESULT {
                if (!env) return E_FAIL;
                env->CreateCoreWebView2Controller(hwnd,
                    Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
                        [hwnd, uiUrl, embeddedHtml](HRESULT, ICoreWebView2Controller* controller) -> HRESULT {
                            if (!controller) return E_FAIL;
                            g_controller = controller;
                            g_controller->get_CoreWebView2(&g_webview);

                            RECT bounds;
                            GetClientRect(hwnd, &bounds);
                            g_controller->put_Bounds(bounds);

                            g_webview->add_WebMessageReceived(
                                Callback<ICoreWebView2WebMessageReceivedEventHandler>(
                                    [hwnd](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                                        LPWSTR raw = nullptr;
                                        if (SUCCEEDED(args->get_WebMessageAsJson(&raw)) && raw) {
                                            std::string msg = toUtf8(raw);
                                            CoTaskMemFree(raw);
                                            handleBridgeMessage(hwnd, msg);
                                        }
                                        return S_OK;
                                    }).Get(), nullptr);

                            if (!embeddedHtml.empty()) { g_webview->NavigateToString(embeddedHtml.c_str()); } else { g_webview->Navigate(uiUrl.c_str()); }
                            return S_OK;
                        }).Get());
                return S_OK;
            }).Get());

    MSG m{};
    while (GetMessageW(&m, nullptr, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    CoUninitialize();
    return 0;
}
