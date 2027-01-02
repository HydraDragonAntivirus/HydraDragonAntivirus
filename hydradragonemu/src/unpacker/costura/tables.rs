//! ECMA-335 metadata table layout, used to compute row sizes so the
//! ManifestResource table (0x28) can be located without parsing everything.

pub const MODULE: usize = 0x00;
pub const TYPEREF: usize = 0x01;
pub const TYPEDEF: usize = 0x02;
pub const FIELD: usize = 0x04;
pub const METHODDEF: usize = 0x06;
pub const PARAM: usize = 0x08;
pub const INTERFACEIMPL: usize = 0x09;
pub const MEMBERREF: usize = 0x0a;
pub const DECLSECURITY: usize = 0x0e;
pub const STANDALONESIG: usize = 0x11;
pub const EVENT: usize = 0x14;
pub const PROPERTY: usize = 0x17;
pub const MODULEREF: usize = 0x1a;
pub const TYPESPEC: usize = 0x1b;
pub const ASSEMBLY: usize = 0x20;
pub const ASSEMBLYREF: usize = 0x23;
pub const FILE: usize = 0x26;
pub const EXPORTEDTYPE: usize = 0x27;
pub const MANIFESTRESOURCE: usize = 0x28;
pub const GENERICPARAM: usize = 0x2a;
pub const GENERICPARAMCONSTRAINT: usize = 0x2c;
pub const METHODSPEC: usize = 0x2b;

#[derive(Clone, Copy, Debug)]
pub enum Coded {
    TypeDefOrRef,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
}

impl Coded {
    pub fn tag_bits(self) -> u32 {
        match self {
            Coded::TypeDefOrRef => 2,
            Coded::HasConstant => 2,
            Coded::HasCustomAttribute => 5,
            Coded::HasFieldMarshal => 1,
            Coded::HasDeclSecurity => 2,
            Coded::MemberRefParent => 3,
            Coded::HasSemantics => 1,
            Coded::MethodDefOrRef => 1,
            Coded::MemberForwarded => 1,
            Coded::Implementation => 2,
            Coded::CustomAttributeType => 3,
            Coded::ResolutionScope => 2,
            Coded::TypeOrMethodDef => 1,
        }
    }

    /// Tables whose row count drives the index width (unused slots are 0).
    pub fn tables(self) -> &'static [usize] {
        match self {
            Coded::TypeDefOrRef => &[TYPEDEF, TYPEREF, TYPESPEC],
            Coded::HasConstant => &[FIELD, PARAM, PROPERTY],
            Coded::HasCustomAttribute => &[
                METHODDEF,
                FIELD,
                TYPEREF,
                TYPEDEF,
                PARAM,
                INTERFACEIMPL,
                MEMBERREF,
                0x00, // Module is handled below via MODULE_TAG_TABLE list
                DECLSECURITY,
                PROPERTY,
                EVENT,
                STANDALONESIG,
                MODULEREF,
                TYPESPEC,
                ASSEMBLY,
                ASSEMBLYREF,
                FILE,
                EXPORTEDTYPE,
                MANIFESTRESOURCE,
                GENERICPARAM,
                GENERICPARAMCONSTRAINT,
                METHODSPEC,
            ],
            Coded::HasFieldMarshal => &[FIELD, PARAM],
            Coded::HasDeclSecurity => &[TYPEDEF, METHODDEF, ASSEMBLY],
            Coded::MemberRefParent => &[TYPEDEF, TYPEREF, MODULEREF, METHODDEF, TYPESPEC],
            Coded::HasSemantics => &[EVENT, PROPERTY],
            Coded::MethodDefOrRef => &[METHODDEF, MEMBERREF],
            Coded::MemberForwarded => &[FIELD, METHODDEF],
            Coded::Implementation => &[FILE, ASSEMBLYREF, EXPORTEDTYPE],
            Coded::CustomAttributeType => &[0xff, 0xff, METHODDEF, MEMBERREF, 0xff],
            Coded::ResolutionScope => &[MODULE, MODULEREF, ASSEMBLYREF, TYPEREF],
            Coded::TypeOrMethodDef => &[TYPEDEF, METHODDEF],
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Col {
    U8,
    U16,
    U32,
    Str,
    Guid,
    Blob,
    Idx(usize),
    C(Coded),
}

use Coded::*;
use Col::*;

/// Column layout of every metadata table, in table order 0x00..0x2c.
pub const SCHEMA: [&[Col]; 45] = [
    // 0x00 Module
    &[U16, Str, Guid, Guid, Guid],
    // 0x01 TypeRef
    &[C(ResolutionScope), Str, Str],
    // 0x02 TypeDef
    &[U32, Str, Str, C(TypeDefOrRef), Idx(FIELD), Idx(METHODDEF)],
    // 0x03 FieldPtr
    &[Idx(FIELD)],
    // 0x04 Field
    &[U16, Str, Blob],
    // 0x05 MethodPtr
    &[Idx(METHODDEF)],
    // 0x06 MethodDef
    &[U32, U16, U16, Str, Blob, Idx(PARAM)],
    // 0x07 ParamPtr
    &[Idx(PARAM)],
    // 0x08 Param
    &[U16, U16, Str],
    // 0x09 InterfaceImpl
    &[Idx(TYPEDEF), C(TypeDefOrRef)],
    // 0x0a MemberRef
    &[C(MemberRefParent), Str, Blob],
    // 0x0b Constant
    &[U8, U8, C(HasConstant), Blob],
    // 0x0c CustomAttribute
    &[C(HasCustomAttribute), C(CustomAttributeType), Blob],
    // 0x0d FieldMarshal
    &[C(HasFieldMarshal), Blob],
    // 0x0e DeclSecurity
    &[U16, C(HasDeclSecurity), Blob],
    // 0x0f ClassLayout
    &[U16, U32, Idx(TYPEDEF)],
    // 0x10 FieldLayout
    &[U32, Idx(FIELD)],
    // 0x11 StandAloneSig
    &[Blob],
    // 0x12 EventMap
    &[Idx(TYPEDEF), Idx(EVENT)],
    // 0x13 EventPtr
    &[Idx(EVENT)],
    // 0x14 Event
    &[U16, Str, C(TypeDefOrRef)],
    // 0x15 PropertyMap
    &[Idx(TYPEDEF), Idx(PROPERTY)],
    // 0x16 PropertyPtr
    &[Idx(PROPERTY)],
    // 0x17 Property
    &[U16, Str, Blob],
    // 0x18 MethodSemantics
    &[U16, Idx(METHODDEF), C(HasSemantics)],
    // 0x19 MethodImpl
    &[Idx(TYPEDEF), C(MethodDefOrRef), C(MethodDefOrRef)],
    // 0x1a ModuleRef
    &[Str],
    // 0x1b TypeSpec
    &[Blob],
    // 0x1c ImplMap
    &[U16, C(MemberForwarded), Str, Idx(MODULEREF)],
    // 0x1d FieldRVA
    &[U32, Idx(FIELD)],
    // 0x1e ENCLog
    &[U32, U32],
    // 0x1f ENCMap
    &[U32],
    // 0x20 Assembly
    &[U32, U16, U16, U16, U16, U32, Blob, Str, Str],
    // 0x21 AssemblyProcessor
    &[U32],
    // 0x22 AssemblyOS
    &[U32, U32, U32],
    // 0x23 AssemblyRef
    &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob],
    // 0x24 AssemblyRefProcessor
    &[U32, Idx(ASSEMBLYREF)],
    // 0x25 AssemblyRefOS
    &[U32, U32, U32, Idx(ASSEMBLYREF)],
    // 0x26 File
    &[U32, Str, Blob],
    // 0x27 ExportedType
    &[U32, U32, Str, Str, C(Implementation)],
    // 0x28 ManifestResource
    &[U32, U32, Str, C(Implementation)],
    // 0x29 NestedClass
    &[Idx(TYPEDEF), Idx(TYPEDEF)],
    // 0x2a GenericParam
    &[U16, U16, C(TypeOrMethodDef), Str],
    // 0x2b MethodSpec
    &[C(MethodDefOrRef), Blob],
    // 0x2c GenericParamConstraint
    &[Idx(GENERICPARAM), C(TypeDefOrRef)],
];
