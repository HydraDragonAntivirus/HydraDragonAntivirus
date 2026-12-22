unit UUpdate;

{ ---------------------------------------------------------------------------
  UUpdate  -  automatic updates from the GitHub releases
  ---------------------------------------------------------------------------
  The latest release of HydraDragonAntivirus/HydraDragonAntivirus carries the
  update asset, update.msi. TUpdateCheckThread reads that release from the
  GitHub API, downloads the MSI once per release (cached under
  %LOCALAPPDATA%\HydraDragonAntivirus\Updates\<tag>) and decides whether it is
  newer than what is installed.

  "Newer" is decided by the MSI package code: every build of update.msi
  gets its own PackageCode, and Windows Installer records the code of the
  package that is installed. The product version is not usable (it is the same
  for every build), and the release tag is nowhere in the installed product.

  InstallUpdate runs msiexec elevated. The product code is fixed, so an update
  over an installed agent is a reinstall of the same product from the new
  package (REINSTALL=ALL REINSTALLMODE=vamus); a plain /i of a newer package
  with the same product code is refused as "already installed".
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils;

type
  TUpdateResult = (urUpToDate, urAvailable, urFailed);

  TUpdateInfo = record
    Tag: string;      // release tag, e.g. viruskov-openedr-6
    MsiPath: string;  // the downloaded update.msi
    Error: string;    // why the check failed (urFailed)
  end;

  TUpdateDoneEvent = procedure(Sender: TObject; AResult: TUpdateResult;
    const AInfo: TUpdateInfo) of object;

  { One update check on a worker thread. FreeOnTerminate=True; OnDone runs on
    the main thread (Synchronize). }
  TUpdateCheckThread = class(TThread)
  private
    FOnDone: TUpdateDoneEvent;
    FResult: TUpdateResult;
    FInfo: TUpdateInfo;
    procedure DoDone;
    procedure Check;
  protected
    procedure Execute; override;
  public
    constructor Create(AOnDone: TUpdateDoneEvent);
  end;

{ Starts msiexec (elevated, UAC prompt) on AMsiPath. True when it was started. }
function InstallUpdate(const AMsiPath: string): Boolean;

{ Call from the owner's destructor (main thread): a check still running then
  finishes without calling back into the freed owner. }
procedure DetachUpdateCallbacks;

implementation

uses
  Windows, ShellApi, fpjson, jsonparser;

const
  ReleasesLatestUrl =
    'https://api.github.com/repos/HydraDragonAntivirus/HydraDragonAntivirus/releases/latest';
  MsiAssetName = 'update.msi';
  // installation\src\BuildInfo.wxi strproductid
  AgentProductCode = '{45CC556C-A03B-42FF-A2FE-000000000000}';
  HttpUserAgent = 'HydraDragon-EDR-GUI';

  // WinINet
  INTERNET_OPEN_TYPE_PRECONFIG = 0;
  INTERNET_FLAG_RELOAD = $80000000;
  INTERNET_FLAG_NO_CACHE_WRITE = $04000000;
  INTERNET_FLAG_SECURE = $00800000;
  HTTP_QUERY_STATUS_CODE = 19;
  HTTP_QUERY_FLAG_NUMBER = $20000000;

  // WinHTTP (fallback when WinINet/SChannel fails with e.g. 0x80090305
  // SEC_E_SECPKG_NOT_FOUND on some VMs / hardened installs)
  WINHTTP_ACCESS_TYPE_NO_PROXY = 1;
  WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY = 4;
  WINHTTP_FLAG_SECURE = $00800000;
  WINHTTP_QUERY_STATUS_CODE = 19;
  WINHTTP_QUERY_FLAG_NUMBER = $20000000;

  // ShellExecuteEx: finish starting the process before returning.
  SEE_MASK_NOASYNC = $00000100;

  // Windows Installer
  INSTALLSTATE_DEFAULT = 5;
  PID_REVNUMBER = 9; // summary information: the package code

type
  HINTERNET = Pointer;
  MSIHANDLE = DWORD;

var
  // Read and written on the main thread only (DoDone runs under Synchronize).
  GCallbacksDetached: Boolean = False;

function InternetOpenW(lpszAgent: PWideChar; dwAccessType: DWORD;
  lpszProxy, lpszProxyBypass: PWideChar; dwFlags: DWORD): HINTERNET;
  stdcall; external 'wininet.dll';
function InternetOpenUrlW(hInternet: HINTERNET; lpszUrl, lpszHeaders: PWideChar;
  dwHeadersLength, dwFlags: DWORD; dwContext: PtrUInt): HINTERNET;
  stdcall; external 'wininet.dll';
function InternetReadFile(hFile: HINTERNET; lpBuffer: Pointer;
  dwNumberOfBytesToRead: DWORD; var lpdwNumberOfBytesRead: DWORD): BOOL;
  stdcall; external 'wininet.dll';
function InternetCloseHandle(hInternet: HINTERNET): BOOL;
  stdcall; external 'wininet.dll';
function HttpQueryInfoW(hRequest: HINTERNET; dwInfoLevel: DWORD; lpBuffer: Pointer;
  var lpdwBufferLength: DWORD; lpdwIndex: PDWORD): BOOL;
  stdcall; external 'wininet.dll';

function WinHttpOpen(pszAgent: PWideChar; dwAccessType: DWORD;
  pszProxyW, pszProxyBypassW: PWideChar; dwFlags: DWORD): Pointer;
  stdcall; external 'winhttp.dll';
function WinHttpConnect(hSession: Pointer; pszServerName: PWideChar;
  nServerPort: Word; dwReserved: DWORD): Pointer;
  stdcall; external 'winhttp.dll';
function WinHttpOpenRequest(hConnect: Pointer; pszVerb, pszObjectName,
  pszVersion, pszReferrer: PWideChar; ppwszAcceptTypes: Pointer;
  dwFlags: DWORD): Pointer; stdcall; external 'winhttp.dll';
function WinHttpSendRequest(hRequest: Pointer; lpszHeaders: PWideChar;
  dwHeadersLength: DWORD; lpOptional: Pointer; dwOptionalLength: DWORD;
  dwTotalLength: DWORD; dwContext: PtrUInt): BOOL;
  stdcall; external 'winhttp.dll';
function WinHttpReceiveResponse(hRequest: Pointer; lpReserved: Pointer): BOOL;
  stdcall; external 'winhttp.dll';
function WinHttpQueryHeaders(hRequest: Pointer; dwInfoLevel: DWORD;
  pwszName: PWideChar; lpBuffer: Pointer; var lpdwBufferLength: DWORD;
  lpdwIndex: PDWORD): BOOL; stdcall; external 'winhttp.dll';
function WinHttpReadData(hRequest: Pointer; lpBuffer: Pointer;
  dwNumberOfBytesToRead: DWORD; var lpdwNumberOfBytesRead: DWORD): BOOL;
  stdcall; external 'winhttp.dll';
function WinHttpCloseHandle(hInternet: Pointer): BOOL;
  stdcall; external 'winhttp.dll';

function MsiQueryProductStateW(szProduct: PWideChar): Integer;
  stdcall; external 'msi.dll';
function MsiGetProductInfoW(szProduct, szAttribute, lpValueBuf: PWideChar;
  var pcchValueBuf: DWORD): UINT; stdcall; external 'msi.dll';
function MsiGetSummaryInformationW(hDatabase: MSIHANDLE; szDatabasePath: PWideChar;
  uiUpdateCount: UINT; var phSummaryInfo: MSIHANDLE): UINT;
  stdcall; external 'msi.dll';
function MsiSummaryInfoGetPropertyW(hSummaryInfo: MSIHANDLE; uiProperty: UINT;
  var puiDataType: UINT; var piValue: Integer; var pftValue: TFileTime;
  szValueBuf: PWideChar; var pcchValueBuf: DWORD): UINT;
  stdcall; external 'msi.dll';
function MsiCloseHandle(hAny: MSIHANDLE): UINT; stdcall; external 'msi.dll';

{ --- HTTP ---------------------------------------------------------------- }

{ GETs AUrl into AOut via WinINet. Raises on failure. }
procedure HttpGetWinInet(const AUrl, AHeaders: UnicodeString; AOut: TStream);
var
  hNet, hUrl: HINTERNET;
  Buf: array[0..65535] of Byte;
  Got, Status, Len: DWORD;
begin
  hNet := InternetOpenW(PWideChar(UnicodeString(HttpUserAgent)),
    INTERNET_OPEN_TYPE_PRECONFIG, nil, nil, 0);
  if hNet = nil then
    raise Exception.CreateFmt('InternetOpen failed (%d)', [GetLastError]);
  try
    hUrl := InternetOpenUrlW(hNet, PWideChar(AUrl),
      PWideChar(AHeaders), Length(AHeaders),
      INTERNET_FLAG_RELOAD or INTERNET_FLAG_NO_CACHE_WRITE or INTERNET_FLAG_SECURE, 0);
    if hUrl = nil then
      raise Exception.CreateFmt('cannot reach %s (%d)', [string(AUrl), GetLastError]);
    try
      Status := 0;
      Len := SizeOf(Status);
      if HttpQueryInfoW(hUrl, HTTP_QUERY_STATUS_CODE or HTTP_QUERY_FLAG_NUMBER,
        @Status, Len, nil) and (Status <> 200) then
        raise Exception.CreateFmt('HTTP %d from %s', [Status, string(AUrl)]);
      repeat
        Got := 0;
        if not InternetReadFile(hUrl, @Buf[0], SizeOf(Buf), Got) then
          raise Exception.CreateFmt('download interrupted (%d)', [GetLastError]);
        if Got > 0 then
          AOut.WriteBuffer(Buf[0], Got);
      until Got = 0;
    finally
      InternetCloseHandle(hUrl);
    end;
  finally
    InternetCloseHandle(hNet);
  end;
end;

{ GETs AUrl into AOut via WinHTTP. Used as a fallback when WinINet fails to
  negotiate TLS (0x80090305 SEC_E_SECPKG_NOT_FOUND) — WinHTTP uses its own
  SChannel setup and handles GitHub's TLS on VMs where WinINet's security
  package is missing. Raises on failure. }
procedure HttpGetWinHttp(const AUrl, AHeaders: UnicodeString; AOut: TStream);
var
  Url, Rest, Host, Path, Headers: UnicodeString;
  Idx, Colon: Integer;
  Port: Word;
  Flags: DWORD;
  hSession, hConnect, hRequest: Pointer;
  Status, Len, Got: DWORD;
  Buf: array[0..65535] of Byte;
  Ok: BOOL;
begin
  Url := AUrl;
  if Pos('https://', LowerCase(Url)) = 1 then
  begin
    Idx := 9;
    Flags := WINHTTP_FLAG_SECURE;
    Port := 443;
  end
  else if Pos('http://', LowerCase(Url)) = 1 then
  begin
    Idx := 8;
    Flags := 0;
    Port := 80;
  end
  else
    raise Exception.CreateFmt('unsupported URL: %s', [string(AUrl)]);

  Rest := Copy(Url, Idx, MaxInt);
  Idx := Pos('/', Rest);
  if Idx = 0 then
  begin
    Host := Rest;
    Path := '/';
  end
  else
  begin
    Host := Copy(Rest, 1, Idx - 1);
    Path := Copy(Rest, Idx, MaxInt);
  end;
  Colon := Pos(':', Host);
  if Colon > 0 then
  begin
    Port := Word(StrToIntDef(Copy(Host, Colon + 1, MaxInt), Port));
    Host := Copy(Host, 1, Colon - 1);
  end;

  hSession := WinHttpOpen(PWideChar(UnicodeString(HttpUserAgent)),
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, nil, nil, 0);
  if hSession = nil then
    hSession := WinHttpOpen(PWideChar(UnicodeString(HttpUserAgent)),
      WINHTTP_ACCESS_TYPE_NO_PROXY, nil, nil, 0);
  if hSession = nil then
    raise Exception.CreateFmt('WinHttpOpen failed (%d)', [GetLastError]);
  hConnect := nil;
  hRequest := nil;
  try
    hConnect := WinHttpConnect(hSession, PWideChar(Host), Port, 0);
    if hConnect = nil then
      raise Exception.CreateFmt('cannot resolve %s (%d)', [string(Host), GetLastError]);
    hRequest := WinHttpOpenRequest(hConnect, 'GET', PWideChar(Path),
      nil, nil, nil, Flags);
    if hRequest = nil then
      raise Exception.CreateFmt('WinHttpOpenRequest failed (%d)', [GetLastError]);

    Headers := AHeaders;
    if Pos('user-agent:', LowerCase(Headers)) = 0 then
      Headers := Headers + 'User-Agent: ' + HttpUserAgent + #13#10;
    if Pos('accept:', LowerCase(Headers)) = 0 then
      Headers := Headers + 'Accept: application/json'#13#10;

    Ok := WinHttpSendRequest(hRequest, PWideChar(Headers), DWORD(Length(Headers)),
      nil, 0, 0, 0);
    if not Ok then
      raise Exception.CreateFmt('WinHttpSendRequest failed (%d)', [GetLastError]);
    if not WinHttpReceiveResponse(hRequest, nil) then
      raise Exception.CreateFmt('WinHttpReceiveResponse failed (%d)', [GetLastError]);

    Status := 0;
    Len := SizeOf(Status);
    if WinHttpQueryHeaders(hRequest,
      WINHTTP_QUERY_STATUS_CODE or WINHTTP_QUERY_FLAG_NUMBER, nil,
      @Status, Len, nil) and (Status <> 200) then
      raise Exception.CreateFmt('HTTP %d from %s', [Status, string(AUrl)]);

    repeat
      Got := 0;
      if not WinHttpReadData(hRequest, @Buf[0], SizeOf(Buf), Got) then
        raise Exception.CreateFmt('download interrupted (%d)', [GetLastError]);
      if Got > 0 then
        AOut.WriteBuffer(Buf[0], Got);
    until Got = 0;
  finally
    if hRequest <> nil then
      WinHttpCloseHandle(hRequest);
    if hConnect <> nil then
      WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
  end;
end;

{ In-process rustls fallback via owlyshield_ransom.dll (bypasses lsass /
  SChannel 0x80090305 failures when launched from a PPL service). }
procedure HttpGetRustls(const AUrl, AHeaders: UnicodeString; AOut: TStream);
type
  TOwlyHttpsGet = function(
    url: PByte; url_len: Cardinal;
    headers: PByte; headers_len: Cardinal;
    out out_ptr: PByte; out out_len: SizeUInt;
    out out_status: Cardinal): Integer; cdecl;
  TOwlyFreeBuf = procedure(ptr: PByte; len: SizeUInt); cdecl;
var
  Lib: HMODULE;
  FnGet: TOwlyHttpsGet;
  FnFree: TOwlyFreeBuf;
  UrlU8, HdrU8: UTF8String;
  OutPtr: PByte;
  OutLen: SizeUInt;
  Status: Cardinal;
  Rc: Integer;
  DllPath: string;
begin
  Lib := GetModuleHandleW('owlyshield_ransom.dll');
  if Lib = 0 then
  begin
    DllPath := ExtractFilePath(ParamStr(0)) + 'owlyshield_ransom.dll';
    if FileExists(DllPath) then
      Lib := LoadLibraryW(PWideChar(UnicodeString(DllPath)));
  end;
  if Lib = 0 then
  begin
    DllPath := 'C:\Program Files\HydraDragonAntivirus\OpenEDR\owlyshield_ransom.dll';
    if FileExists(DllPath) then
      Lib := LoadLibraryW(PWideChar(UnicodeString(DllPath)));
  end;
  if Lib = 0 then
    raise Exception.Create('owlyshield_ransom.dll not found');

  Pointer(FnGet) := GetProcAddress(Lib, 'owlyshield_https_get');
  Pointer(FnFree) := GetProcAddress(Lib, 'owlyshield_free_buf');
  if (not Assigned(FnGet)) or (not Assigned(FnFree)) then
    raise Exception.Create('owlyshield_https_get export missing (DLL outdated)');

  UrlU8 := UTF8Encode(AUrl);
  HdrU8 := UTF8Encode(AHeaders);
  OutPtr := nil;
  OutLen := 0;
  Status := 0;
  Rc := FnGet(
    PByte(PAnsiChar(UrlU8)), Length(UrlU8),
    PByte(PAnsiChar(HdrU8)), Length(HdrU8),
    OutPtr, OutLen, Status);
  if Rc <> 0 then
    raise Exception.CreateFmt('rustls https_get failed (rc=%d)', [Rc]);
  try
    if Status <> 200 then
      raise Exception.CreateFmt('HTTP %d from %s', [Status, string(AUrl)]);
    if (OutPtr <> nil) and (OutLen > 0) then
      AOut.WriteBuffer(OutPtr^, OutLen);
  finally
    if OutPtr <> nil then
      FnFree(OutPtr, OutLen);
  end;
end;

{ GETs AUrl into AOut: WinINet first, then WinHTTP, then in-process rustls
  (owlyshield_ransom.dll) when SChannel returns 0x80090305. }
procedure HttpGet(const AUrl, AHeaders: UnicodeString; AOut: TStream);
var
  FirstError, SecondError: string;
begin
  try
    HttpGetWinInet(AUrl, AHeaders, AOut);
  except
    on E: Exception do
    begin
      FirstError := E.Message;
      AOut.Size := 0;
      AOut.Position := 0;
      try
        HttpGetWinHttp(AUrl, AHeaders, AOut);
      except
        on E2: Exception do
        begin
          SecondError := E2.Message;
          AOut.Size := 0;
          AOut.Position := 0;
          try
            HttpGetRustls(AUrl, AHeaders, AOut);
          except
            on E3: Exception do
              raise Exception.CreateFmt('%s (WinHTTP fallback: %s; rustls fallback: %s)',
                [FirstError, SecondError, E3.Message]);
          end;
        end;
      end;
    end;
  end;
end;

{ --- Windows Installer --------------------------------------------------- }

function InstalledPackageCode: string;
var
  Buf: array[0..63] of WideChar;
  Len: DWORD;
begin
  Result := '';
  Len := Length(Buf);
  if MsiGetProductInfoW(PWideChar(UnicodeString(AgentProductCode)),
    PWideChar(UnicodeString('PackageCode')), @Buf[0], Len) = ERROR_SUCCESS then
    Result := string(UnicodeString(PWideChar(@Buf[0])));
end;

function MsiFilePackageCode(const AMsiPath: string): string;
var
  hSum: MSIHANDLE;
  DataType: UINT;
  IntVal: Integer;
  Ft: TFileTime;
  Buf: array[0..63] of WideChar;
  Len: DWORD;
begin
  Result := '';
  hSum := 0;
  if MsiGetSummaryInformationW(0, PWideChar(UnicodeString(AMsiPath)), 0, hSum) <> ERROR_SUCCESS then
    Exit;
  try
    Len := Length(Buf);
    if MsiSummaryInfoGetPropertyW(hSum, PID_REVNUMBER, DataType, IntVal, Ft,
      @Buf[0], Len) = ERROR_SUCCESS then
      Result := string(UnicodeString(PWideChar(@Buf[0])));
  finally
    MsiCloseHandle(hSum);
  end;
end;

function AgentInstalled: Boolean;
begin
  Result := MsiQueryProductStateW(PWideChar(UnicodeString(AgentProductCode))) =
    INSTALLSTATE_DEFAULT;
end;

{ --- cache --------------------------------------------------------------- }

function FileSizeOf(const APath: string): Int64;
var
  Sr: TSearchRec;
begin
  Result := -1;
  if FindFirst(APath, faAnyFile, Sr) = 0 then
  begin
    Result := Sr.Size;
    SysUtils.FindClose(Sr);
  end;
end;

function UpdatesDir: string;
begin
  Result := IncludeTrailingPathDelimiter(SysUtils.GetEnvironmentVariable('LOCALAPPDATA')) +
    'HydraDragonAntivirus\Updates\';
end;

{ Removes the cached MSIs of every release except AKeepTag. }
procedure PruneCache(const AKeepTag: string);
var
  Sr: TSearchRec;
  Dir: string;
begin
  Dir := UpdatesDir;
  if FindFirst(Dir + '*', faDirectory, Sr) = 0 then
  try
    repeat
      if ((Sr.Attr and faDirectory) <> 0) and (Sr.Name <> '.') and (Sr.Name <> '..') and
         not SameText(Sr.Name, AKeepTag) then
      begin
        SysUtils.DeleteFile(Dir + Sr.Name + '\' + MsiAssetName);
        RemoveDir(Dir + Sr.Name);
      end;
    until FindNext(Sr) <> 0;
  finally
    SysUtils.FindClose(Sr);
  end;
end;

{ --- TUpdateCheckThread -------------------------------------------------- }

constructor TUpdateCheckThread.Create(AOnDone: TUpdateDoneEvent);
begin
  FOnDone := AOnDone;
  FreeOnTerminate := True;
  inherited Create(False);
end;

procedure TUpdateCheckThread.Execute;
begin
  FResult := urFailed;
  FInfo := Default(TUpdateInfo);
  try
    Check;
  except
    on E: Exception do
    begin
      FResult := urFailed;
      FInfo.Error := E.Message;
    end;
  end;
  Synchronize(@DoDone);
end;

procedure TUpdateCheckThread.Check;
var
  Json: TStringStream;
  Root: TJSONData;
  Assets: TJSONArray;
  Asset: TJSONObject;
  I: Integer;
  Url, Dir, Part: string;
  Size: Int64;
  F: TFileStream;
  Installed, Offered: string;
begin
  // 1. The latest (non-draft, non-prerelease) release and its update.msi.
  Json := TStringStream.Create('');
  try
    HttpGet(ReleasesLatestUrl, 'Accept: application/vnd.github+json'#13#10, Json);
    Root := GetJSON(Json.DataString);
  finally
    Json.Free;
  end;
  try
    FInfo.Tag := Root.FindPath('tag_name').AsString;
    Url := '';
    Size := -1;
    Assets := TJSONArray(Root.FindPath('assets'));
    if Assets <> nil then
      for I := 0 to Assets.Count - 1 do
      begin
        Asset := Assets.Objects[I];
        if SameText(Asset.Get('name', ''), MsiAssetName) then
        begin
          Url := Asset.Get('browser_download_url', '');
          Size := Asset.Get('size', Int64(-1));
          Break;
        end;
      end;
  finally
    Root.Free;
  end;
  if (FInfo.Tag = '') or (Url = '') then
    raise Exception.Create('the latest release has no ' + MsiAssetName);

  // 2. Downloaded once per release; a complete earlier download is reused.
  Dir := UpdatesDir + FInfo.Tag + '\';
  FInfo.MsiPath := Dir + MsiAssetName;
  if not (FileExists(FInfo.MsiPath) and ((Size < 0) or (FileSizeOf(FInfo.MsiPath) = Size))) then
  begin
    ForceDirectories(Dir);
    Part := FInfo.MsiPath + '.part';
    F := TFileStream.Create(Part, fmCreate);
    try
      HttpGet(UnicodeString(Url), '', F);
    finally
      F.Free;
    end;
    SysUtils.DeleteFile(FInfo.MsiPath);
    if not RenameFile(Part, FInfo.MsiPath) then
      raise Exception.Create('cannot store ' + FInfo.MsiPath);
  end;
  PruneCache(FInfo.Tag);

  // 3. Newer = a different package than the installed one.
  Offered := MsiFilePackageCode(FInfo.MsiPath);
  if Offered = '' then
    raise Exception.Create('the downloaded ' + MsiAssetName + ' is not a valid MSI');
  Installed := InstalledPackageCode;
  if (Installed <> '') and SameText(Installed, Offered) then
    FResult := urUpToDate
  else
    FResult := urAvailable;
end;

procedure TUpdateCheckThread.DoDone;
begin
  if Assigned(FOnDone) and not GCallbacksDetached then
    FOnDone(Self, FResult, FInfo);
end;

procedure DetachUpdateCallbacks;
begin
  GCallbacksDetached := True;
end;

{ --- install ------------------------------------------------------------- }

function InstallUpdate(const AMsiPath: string): Boolean;
var
  Sei: TShellExecuteInfoW;
  Params: UnicodeString;
begin
  if AgentInstalled then
    Params := '/i "' + UnicodeString(AMsiPath) +
      '" REINSTALL=ALL REINSTALLMODE=vamus /passive /promptrestart'
  else
    Params := '/i "' + UnicodeString(AMsiPath) + '" /passive /promptrestart';
  FillChar(Sei, SizeOf(Sei), 0);
  Sei.cbSize := SizeOf(Sei);
  Sei.fMask := SEE_MASK_NOASYNC;
  Sei.lpVerb := 'runas';
  Sei.lpFile := 'msiexec.exe';
  Sei.lpParameters := PWideChar(Params);
  Sei.nShow := SW_SHOWNORMAL;
  Result := ShellExecuteExW(@Sei);
end;

end.
