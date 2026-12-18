extern int tempc;

enum {
    FLAGS_UNKNOWN,

    FLAGS_ZN8,
    FLAGS_ZN16,
    FLAGS_ZN32,

    FLAGS_ADD8,
    FLAGS_ADD16,
    FLAGS_ADD32,

    FLAGS_SUB8,
    FLAGS_SUB16,
    FLAGS_SUB32,

    FLAGS_SHL8,
    FLAGS_SHL16,
    FLAGS_SHL32,

    FLAGS_SHR8,
    FLAGS_SHR16,
    FLAGS_SHR32,

    FLAGS_SAR8,
    FLAGS_SAR16,
    FLAGS_SAR32,

    FLAGS_ROL8,
    FLAGS_ROL16,
    FLAGS_ROL32,

    FLAGS_ROR8,
    FLAGS_ROR16,
    FLAGS_ROR32,

    FLAGS_INC8,
    FLAGS_INC16,
    FLAGS_INC32,

    FLAGS_DEC8,
    FLAGS_DEC16,
    FLAGS_DEC32,

    FLAGS_ADC8,
    FLAGS_ADC16,
    FLAGS_ADC32,

    FLAGS_SBC8,
    FLAGS_SBC16,
    FLAGS_SBC32,

    /* SHRD: SHR's flags, but the bits shifted in come from the other
       operand, so OF (the sign changing) looks at the result. */
    FLAGS_SHRD16,
    FLAGS_SHRD32
};

static __inline int
ZF_SET(void)
{
    switch (cpu_state.flags_op) {
        case FLAGS_ZN8:
        case FLAGS_ZN16:
        case FLAGS_ZN32:
        case FLAGS_ADD8:
        case FLAGS_ADD16:
        case FLAGS_ADD32:
        case FLAGS_SUB8:
        case FLAGS_SUB16:
        case FLAGS_SUB32:
        case FLAGS_SHL8:
        case FLAGS_SHL16:
        case FLAGS_SHL32:
        case FLAGS_SHR8:
        case FLAGS_SHR16:
        case FLAGS_SHRD16:
        case FLAGS_SHR32:
        case FLAGS_SHRD32:
        case FLAGS_SAR8:
        case FLAGS_SAR16:
        case FLAGS_SAR32:
        case FLAGS_INC8:
        case FLAGS_INC16:
        case FLAGS_INC32:
        case FLAGS_DEC8:
        case FLAGS_DEC16:
        case FLAGS_DEC32:
        case FLAGS_ADC8:
        case FLAGS_ADC16:
        case FLAGS_ADC32:
        case FLAGS_SBC8:
        case FLAGS_SBC16:
        case FLAGS_SBC32:
            return !cpu_state.flags_res;

        case FLAGS_ROL8:
        case FLAGS_ROL16:
        case FLAGS_ROL32:
        case FLAGS_ROR8:
        case FLAGS_ROR16:
        case FLAGS_ROR32:
        case FLAGS_UNKNOWN:
            return cpu_state.flags & Z_FLAG;
    }

    return 0;
}

static __inline int
NF_SET(void)
{
    switch (cpu_state.flags_op) {
        case FLAGS_ZN8:
        case FLAGS_ADD8:
        case FLAGS_SUB8:
        case FLAGS_SHL8:
        case FLAGS_SHR8:
        case FLAGS_SAR8:
        case FLAGS_INC8:
        case FLAGS_DEC8:
        case FLAGS_ADC8:
        case FLAGS_SBC8:
            return cpu_state.flags_res & 0x80;

        case FLAGS_ZN16:
        case FLAGS_ADD16:
        case FLAGS_SUB16:
        case FLAGS_SHL16:
        case FLAGS_SHR16:
        case FLAGS_SHRD16:
        case FLAGS_SAR16:
        case FLAGS_INC16:
        case FLAGS_DEC16:
        case FLAGS_ADC16:
        case FLAGS_SBC16:
            return cpu_state.flags_res & 0x8000;

        case FLAGS_ZN32:
        case FLAGS_ADD32:
        case FLAGS_SUB32:
        case FLAGS_SHL32:
        case FLAGS_SHR32:
        case FLAGS_SHRD32:
        case FLAGS_SAR32:
        case FLAGS_INC32:
        case FLAGS_DEC32:
        case FLAGS_ADC32:
        case FLAGS_SBC32:
            return cpu_state.flags_res & 0x80000000;

        case FLAGS_ROL8:
        case FLAGS_ROL16:
        case FLAGS_ROL32:
        case FLAGS_ROR8:
        case FLAGS_ROR16:
        case FLAGS_ROR32:
        case FLAGS_UNKNOWN:
            return cpu_state.flags & N_FLAG;
    }

    return 0;
}

static __inline int
PF_SET(void)
{
    switch (cpu_state.flags_op) {
        case FLAGS_ZN8:
        case FLAGS_ZN16:
        case FLAGS_ZN32:
        case FLAGS_ADD8:
        case FLAGS_ADD16:
        case FLAGS_ADD32:
        case FLAGS_SUB8:
        case FLAGS_SUB16:
        case FLAGS_SUB32:
        case FLAGS_SHL8:
        case FLAGS_SHL16:
        case FLAGS_SHL32:
        case FLAGS_SHR8:
        case FLAGS_SHR16:
        case FLAGS_SHRD16:
        case FLAGS_SHR32:
        case FLAGS_SHRD32:
        case FLAGS_SAR8:
        case FLAGS_SAR16:
        case FLAGS_SAR32:
        case FLAGS_INC8:
        case FLAGS_INC16:
        case FLAGS_INC32:
        case FLAGS_DEC8:
        case FLAGS_DEC16:
        case FLAGS_DEC32:
        case FLAGS_ADC8:
        case FLAGS_ADC16:
        case FLAGS_ADC32:
        case FLAGS_SBC8:
        case FLAGS_SBC16:
        case FLAGS_SBC32:
            return znptable8[cpu_state.flags_res & 0xff] & P_FLAG;

        case FLAGS_ROL8:
        case FLAGS_ROL16:
        case FLAGS_ROL32:
        case FLAGS_ROR8:
        case FLAGS_ROR16:
        case FLAGS_ROR32:
        case FLAGS_UNKNOWN:
            return cpu_state.flags & P_FLAG;
    }

    return 0;
}

static __inline int
VF_SET(void)
{
    switch (cpu_state.flags_op) {
        case FLAGS_ZN8:
        case FLAGS_ZN16:
        case FLAGS_ZN32:
        case FLAGS_SAR8:
        case FLAGS_SAR16:
        case FLAGS_SAR32:
            return 0;

        case FLAGS_ADC8:
        case FLAGS_ADD8:
        case FLAGS_INC8:
            return !((cpu_state.flags_op1 ^ cpu_state.flags_op2) & 0x80) && ((cpu_state.flags_op1 ^ cpu_state.flags_res) & 0x80);
        case FLAGS_ADC16:
        case FLAGS_ADD16:
        case FLAGS_INC16:
            return !((cpu_state.flags_op1 ^ cpu_state.flags_op2) & 0x8000) && ((cpu_state.flags_op1 ^ cpu_state.flags_res) & 0x8000);
        case FLAGS_ADC32:
        case FLAGS_ADD32:
        case FLAGS_INC32:
            return !((cpu_state.flags_op1 ^ cpu_state.flags_op2) & 0x80000000) && ((cpu_state.flags_op1 ^ cpu_state.flags_res) & 0x80000000);

        case FLAGS_SBC8:
        case FLAGS_SUB8:
        case FLAGS_DEC8:
            return ((cpu_state.flags_op1 ^ cpu_state.flags_op2) & (cpu_state.flags_op1 ^ cpu_state.flags_res) & 0x80);
        case FLAGS_SBC16:
        case FLAGS_SUB16:
        case FLAGS_DEC16:
            return ((cpu_state.flags_op1 ^ cpu_state.flags_op2) & (cpu_state.flags_op1 ^ cpu_state.flags_res) & 0x8000);
        case FLAGS_SBC32:
        case FLAGS_SUB32:
        case FLAGS_DEC32:
            return ((cpu_state.flags_op1 ^ cpu_state.flags_op2) & (cpu_state.flags_op1 ^ cpu_state.flags_res) & 0x80000000);

        case FLAGS_SHL8:
            return (((cpu_state.flags_op1 << cpu_state.flags_op2) ^ (cpu_state.flags_op1 << (cpu_state.flags_op2 - 1))) & 0x80);
        case FLAGS_SHL16:
            return (((cpu_state.flags_op1 << cpu_state.flags_op2) ^ (cpu_state.flags_op1 << (cpu_state.flags_op2 - 1))) & 0x8000);
        case FLAGS_SHL32:
            return (((cpu_state.flags_op1 << cpu_state.flags_op2) ^ (cpu_state.flags_op1 << (cpu_state.flags_op2 - 1))) & 0x80000000);

        case FLAGS_SHR8:
            return ((cpu_state.flags_op2 == 1) && (cpu_state.flags_op1 & 0x80));
        case FLAGS_SHR16:
            return ((cpu_state.flags_op2 == 1) && (cpu_state.flags_op1 & 0x8000));
        case FLAGS_SHR32:
            return ((cpu_state.flags_op2 == 1) && (cpu_state.flags_op1 & 0x80000000));
        case FLAGS_SHRD16:
            return ((cpu_state.flags_res ^ cpu_state.flags_op1) & 0x8000) ? 1 : 0;
        case FLAGS_SHRD32:
            return ((cpu_state.flags_res ^ cpu_state.flags_op1) & 0x80000000) ? 1 : 0;

        case FLAGS_ROL8:
            return (cpu_state.flags_res ^ (cpu_state.flags_res >> 7)) & 1;
        case FLAGS_ROL16:
            return (cpu_state.flags_res ^ (cpu_state.flags_res >> 15)) & 1;
        case FLAGS_ROL32:
            return (cpu_state.flags_res ^ (cpu_state.flags_res >> 31)) & 1;

        case FLAGS_ROR8:
            return (cpu_state.flags_res ^ (cpu_state.flags_res >> 1)) & 0x40;
        case FLAGS_ROR16:
            return (cpu_state.flags_res ^ (cpu_state.flags_res >> 1)) & 0x4000;
        case FLAGS_ROR32:
            return (cpu_state.flags_res ^ (cpu_state.flags_res >> 1)) & 0x40000000;

        case FLAGS_UNKNOWN:
            return cpu_state.flags & V_FLAG;
    }

    return 0;
}

static __inline int
AF_SET(void)
{
    switch (cpu_state.flags_op) {
        case FLAGS_ZN8:
        case FLAGS_ZN16:
        case FLAGS_ZN32:
        case FLAGS_SHL8:
        case FLAGS_SHL16:
        case FLAGS_SHL32:
        case FLAGS_SHR8:
        case FLAGS_SHR16:
        case FLAGS_SHRD16:
        case FLAGS_SHR32:
        case FLAGS_SHRD32:
        case FLAGS_SAR8:
        case FLAGS_SAR16:
        case FLAGS_SAR32:
            return 0;

        case FLAGS_ADD8:
        case FLAGS_ADD16:
        case FLAGS_ADD32:
        case FLAGS_INC8:
        case FLAGS_INC16:
        case FLAGS_INC32:
            return ((cpu_state.flags_op1 & 0xF) + (cpu_state.flags_op2 & 0xF)) & 0x10;

        case FLAGS_ADC8:
            return ((cpu_state.flags_res & 0xf) < (cpu_state.flags_op1 & 0xf)) || ((cpu_state.flags_res & 0xf) == (cpu_state.flags_op1 & 0xf) && (cpu_state.flags_op2 & 0xf) == 0xf);
        case FLAGS_ADC16:
            return ((cpu_state.flags_res & 0xf) < (cpu_state.flags_op1 & 0xf)) || ((cpu_state.flags_res & 0xf) == (cpu_state.flags_op1 & 0xf) && (cpu_state.flags_op2 & 0xf) == 0xf);
        case FLAGS_ADC32:
            return ((cpu_state.flags_res & 0xf) < (cpu_state.flags_op1 & 0xf)) || ((cpu_state.flags_res & 0xf) == (cpu_state.flags_op1 & 0xf) && (cpu_state.flags_op2 & 0xf) == 0xf);

        case FLAGS_SUB8:
        case FLAGS_SUB16:
        case FLAGS_SUB32:
        case FLAGS_DEC8:
        case FLAGS_DEC16:
        case FLAGS_DEC32:
            return ((cpu_state.flags_op1 & 0xF) - (cpu_state.flags_op2 & 0xF)) & 0x10;

        case FLAGS_SBC8:
        case FLAGS_SBC16:
        case FLAGS_SBC32:
            return ((cpu_state.flags_op1 & 0xf) < (cpu_state.flags_op2 & 0xf)) || ((cpu_state.flags_op1 & 0xf) == (cpu_state.flags_op2 & 0xf) && (cpu_state.flags_res & 0xf) != 0);

        case FLAGS_ROL8:
        case FLAGS_ROL16:
        case FLAGS_ROL32:
        case FLAGS_ROR8:
        case FLAGS_ROR16:
        case FLAGS_ROR32:
        case FLAGS_UNKNOWN:
            return cpu_state.flags & A_FLAG;
    }

    return 0;
}

static __inline int
CF_SET(void)
{
    switch (cpu_state.flags_op) {
        case FLAGS_ADD8:
            return ((cpu_state.flags_op1 + cpu_state.flags_op2) & 0x100) ? 1 : 0;
        case FLAGS_ADD16:
            return ((cpu_state.flags_op1 + cpu_state.flags_op2) & 0x10000) ? 1 : 0;
        case FLAGS_ADD32:
            return (cpu_state.flags_res < cpu_state.flags_op1);

        case FLAGS_ADC8:
            return (cpu_state.flags_res < cpu_state.flags_op1) || (cpu_state.flags_res == cpu_state.flags_op1 && cpu_state.flags_op2 == 0xff);
        case FLAGS_ADC16:
            return (cpu_state.flags_res < cpu_state.flags_op1) || (cpu_state.flags_res == cpu_state.flags_op1 && cpu_state.flags_op2 == 0xffff);
        case FLAGS_ADC32:
            return (cpu_state.flags_res < cpu_state.flags_op1) || (cpu_state.flags_res == cpu_state.flags_op1 && cpu_state.flags_op2 == 0xffffffff);

        case FLAGS_SUB8:
        case FLAGS_SUB16:
        case FLAGS_SUB32:
            return (cpu_state.flags_op1 < cpu_state.flags_op2);

        case FLAGS_SBC8:
        case FLAGS_SBC16:
        case FLAGS_SBC32:
            return (cpu_state.flags_op1 < cpu_state.flags_op2) || (cpu_state.flags_op1 == cpu_state.flags_op2 && cpu_state.flags_res != 0);

        case FLAGS_SHL8:
            return ((cpu_state.flags_op1 << (cpu_state.flags_op2 - 1)) & 0x80) ? 1 : 0;
        case FLAGS_SHL16:
            return ((cpu_state.flags_op1 << (cpu_state.flags_op2 - 1)) & 0x8000) ? 1 : 0;
        case FLAGS_SHL32:
            return ((cpu_state.flags_op1 << (cpu_state.flags_op2 - 1)) & 0x80000000) ? 1 : 0;

        case FLAGS_SHR8:
        case FLAGS_SHR16:
        case FLAGS_SHRD16:
        case FLAGS_SHR32:
        case FLAGS_SHRD32:
            return (cpu_state.flags_op1 >> (cpu_state.flags_op2 - 1)) & 1;

        case FLAGS_SAR8:
            return ((int8_t) cpu_state.flags_op1 >> (cpu_state.flags_op2 - 1)) & 1;
        case FLAGS_SAR16:
            return ((int16_t) cpu_state.flags_op1 >> (cpu_state.flags_op2 - 1)) & 1;
        case FLAGS_SAR32:
            return ((int32_t) cpu_state.flags_op1 >> (cpu_state.flags_op2 - 1)) & 1;

        case FLAGS_ZN8:
        case FLAGS_ZN16:
        case FLAGS_ZN32:
            return 0;

        case FLAGS_ROL8:
        case FLAGS_ROL16:
        case FLAGS_ROL32:
            return cpu_state.flags_res & 1;

        case FLAGS_ROR8:
            return (cpu_state.flags_res & 0x80) ? 1 : 0;
        case FLAGS_ROR16:
            return (cpu_state.flags_res & 0x8000) ? 1 : 0;
        case FLAGS_ROR32:
            return (cpu_state.flags_res & 0x80000000) ? 1 : 0;

        case FLAGS_DEC8:
        case FLAGS_DEC16:
        case FLAGS_DEC32:
        case FLAGS_INC8:
        case FLAGS_INC16:
        case FLAGS_INC32:
        case FLAGS_UNKNOWN:
            return cpu_state.flags & C_FLAG;
    }

    return 0;
}

