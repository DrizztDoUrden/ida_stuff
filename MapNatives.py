import idaapi;
import ida_xref;
import idc;
import ida_hexrays;
import ida_typeinf;

def FindDeg2RadString() -> idaapi.ea_t | None:
    print("Searching for Deg2Rad string");
    deg2RadStart = bytes([0x44, 0x65, 0x67, 0x32, 0x52, 0x61, 0x64, 0x00]);
    ea = idaapi.find_bytes(deg2RadStart, 0);
    if ea < 0 or ea >= 0xffffffffffffffff:
        return;
    return idaapi.ea_t(ea);

def FindXRefTo(to: idaapi.ea_t) -> idaapi.ea_t | None:
    xref = ida_xref.get_first_dref_to(to);
    if xref < 0 or xref >= 0xffffffffffffffff:
        return;
    return idaapi.ea_t(xref);

def FindInitGameNatives(dataRefToDeg2RadString: idaapi.ea_t) -> idaapi.func_t | None:
    print("Searching for InitGameNatives");
    pInitGameNatives = idaapi.get_func(dataRefToDeg2RadString);
    print(f"{pInitGameNatives.name} at {pInitGameNatives.start_ea:#8x}");
    return pInitGameNatives;

def FindInitEditorNatives(deg2RadStringEA: idaapi.ea_t, dataRefToDeg2RadString: idaapi.ea_t) -> idaapi.func_t | None:
    print("Searching for InitEditorNatives");
    pInitEditorNatives = idaapi.get_func(ida_xref.get_next_dref_to(deg2RadStringEA, dataRefToDeg2RadString));
    print(f"{pInitEditorNatives.name} at {pInitEditorNatives.start_ea:#8x}");
    return pInitEditorNatives;

def UpdateFunction(funcAddress: idaapi.ea_t, funcName: str, jArgs: str) -> idaapi.ea_t | None:
    func = idaapi.get_func(funcAddress);
    cfunc = ida_hexrays.decompile(func) if func else None;
    lvars = cfunc.get_lvars() if cfunc else None;
    rawargs = jArgs[jArgs.index("(") + 1:jArgs.index(")")];
    rawret = jArgs[jArgs.index(")") + 1:];

    match rawret[0]:
        case "V": ret = "void";
        case "I": ret = "int";
        case "R": ret = "unreal";
        case "B": ret = "BOOL";
        case "S": ret = "unsigned int";
        case "H": ret = "unsigned int";
        case "C": ret = "unsigned int";
        case _: ret = "int";

    args = "";
    argIdx = 0;
    while len(rawargs) > 0:
        argType = "void*";
        argName = "arg";

        match rawargs[0]:
            case "I":
                argType = "int";
                argName = "jassInt";
                rawargs = rawargs[1:];
            case "R":
                argType = "unreal*";
                argName = "jassReal";
                rawargs = rawargs[1:];
            case "B":
                argType = "BOOL";
                argName = "jassBool";
                rawargs = rawargs[1:];
            case "C":
                argType = "unsigned int";
                argName = "jassCode";
                rawargs = rawargs[1:];
            case "S":
                argType = "RCString*";
                argName = "jassString";
                rawargs = rawargs[1:];
            case "H":
                semicolon = rawargs.index(";");
                argType = "unsigned int";
                argName = rawargs[1:semicolon];
                rawargs = rawargs[(semicolon + 1):];
            case _:
                argType = "int";
                argName = "jassInvalidArg";
                rawargs = rawargs[1:];

        if cfunc and lvars:
            funcArgIdx = cfunc.argidx[argIdx];
            carg = lvars[funcArgIdx];
            cfunc.mba.set_nice_lvar_name(carg, argName);

        if len(args) > 0:
            args += ", ";
        args += f"{argType} {argName}{argIdx}";
        argIdx = argIdx + 1;
    
    if cfunc and lvars:
        cfunc.build_c_tree()

    funcType = f"{ret} __cdecl j{funcName}({args});";
    
    # print(f"Updating sub_{funcAddress:#8x} into {funcType}");
    idc.set_name(funcAddress, f"j{funcName}", idc.SN_NOWARN);
    idc.SetType(funcAddress, funcType);

def MapNative(address: idaapi.ea_t) -> idaapi.ea_t | None:
    argsAddress = idc.get_wide_dword(address + 0x1);
    nameAddress = idc.get_wide_dword(address + 0x6);
    funcAddress = idc.get_wide_dword(address + 0xB);

    funcName = str(idc.get_strlit_contents(nameAddress, -1))[2:-1];
    argsString = str(idc.get_strlit_contents(argsAddress, -1))[2:-1];
    
    idc.set_name(nameAddress, f"a{funcName}", idc.SN_NOWARN);
    UpdateFunction(funcAddress, funcName, argsString);

def MapAllNatives(pInitGameNatives: idaapi.func_t) -> idaapi.ea_t | None:
    startAddress = pInitGameNatives.start_ea + 0x5;
    address = startAddress;

    while not idaapi.func_contains(pInitGameNatives, address) or idc.get_wide_byte(address) != 0xC3:
        MapNative(address);
        address = address + 0x14;
        if idc.get_wide_byte(address) == 0x83 and idc.get_wide_byte(address + 1) == 0xC4:
            address = address + 0x3;

def PredefineTypes():
    til = ida_typeinf.get_idati();

    def FindOrRegisterType(name: str, decl: str):
        decl = decl.replace("<>", name);
        type = ida_typeinf.tinfo_t();
        if not type.get_named_type(til, name):
            parsed = ida_typeinf.parse_decl(type, til, decl, 0);
            if not parsed:
                raise RuntimeError(f"Failed to register {name}:\n{decl}");
            type.set_named_type(til, name);
            print(f"Type {name} not found, registering.");
        return type;

    FindOrRegisterType("RCString", """struct <>;""");

    FindOrRegisterType("unreal", """union <>
    {
        float value;
        unsigned int bits;
    };""");

def main():
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler is not available")

    deg2RadStringEA = FindDeg2RadString();
    if deg2RadStringEA == None:
        raise RuntimeError("Failed to find Deg2Rad string");

    dataRefToDeg2RadString = FindXRefTo(deg2RadStringEA);
    if dataRefToDeg2RadString == None:
        raise RuntimeError("Failed to find data xreference to Deg2Rad string");

    pInitGameNatives = FindInitGameNatives(dataRefToDeg2RadString);
    if pInitGameNatives == None:
        raise RuntimeError("Failed to find InitGameNatives");

    idc.set_name(pInitGameNatives.start_ea, "InitGameNatives", idc.SN_NOWARN);
    idc.SetType(pInitGameNatives.start_ea, "void __cdecl InitGameNatives();");

    pInitEditorNatives = FindInitEditorNatives(deg2RadStringEA, dataRefToDeg2RadString);
    if pInitEditorNatives != None:
        idc.set_name(pInitEditorNatives.start_ea, "InitEditorNatives", idc.SN_NOWARN);
        idc.SetType(pInitEditorNatives.start_ea, "void __cdecl InitEditorNatives();");

    pBindNative = idc.get_operand_value(dataRefToDeg2RadString + 0xA, 0);
    if pBindNative != None and idaapi.get_func(pBindNative) != None:
        idc.set_name(pBindNative, "BindNative", idc.SN_NOWARN);
        idc.SetType(pBindNative, "void __cdecl BindNative(void* func, char const* name, char const* args);");

    PredefineTypes();

    MapAllNatives(pInitGameNatives);

main();
