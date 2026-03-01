#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <stdint.h> 
#include <stddef.h>
typedef struct _IMAGE_DOS_HEADER {
    uint16_t e_magic;      // Magic number (0x5A4D = "MZ")
    uint16_t e_cblp;       // Bytes on last page of file
    uint16_t e_cp;         // Pages in file
    uint16_t e_crlc;       // Relocations
    uint16_t e_cparhdr;    // Size of header in paragraphs
    uint16_t e_minalloc;   // Minimum extra paragraphs needed
    uint16_t e_maxalloc;   // Maximum extra paragraphs needed
    uint16_t e_ss;         // Initial (relative) SS value
    uint16_t e_sp;         // Initial SP value
    uint16_t e_csum;       // Checksum
    uint16_t e_ip;         // Initial IP value
    uint16_t e_cs;         // Initial (relative) CS value
    uint16_t e_lfarlc;     // File address of relocation table
    uint16_t e_ovno;       // Overlay number
    uint16_t e_res[4];     // Reserved words
    uint16_t e_oemid;      // OEM identifier (for e_oeminfo)
    uint16_t e_oeminfo;    // OEM information; e_oemid specific
    uint16_t e_res2[10];   // Reserved words
    uint32_t e_lfanew;     // File address of new exe header (PE header)
} IMAGE_DOS_HEADER, *PIMAGE_DOS_HEADER;

typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} COFF_HEADER;
typedef struct _IMAGE_DATA_DIRECTORY {
    uint32_t VirtualAddress;  // RVA таблицы
    uint32_t Size;           // Размер таблицы
} IMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER32{
    uint16_t Magic;
    uint8_t  MajorLinkerVersion;
    uint8_t  MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint32_t BaseOfData;  
    // Windows-Specific Fields
    uint32_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint32_t SizeOfStackReserve;
    uint32_t SizeOfStackCommit;
    uint32_t SizeOfHeapReserve;
    uint32_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    // Data Directories (16 записей)
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER32, *PIMAGE_OPTIONAL_HEADER32;

typedef struct _IMAGE_OPTIONAL_HEADER64{
    // Standard Fields 
    uint16_t Magic;
    uint8_t  MajorLinkerVersion;
    uint8_t  MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    // Windows-Specific Fields
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    // Data Directories 
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64, *PIMAGE_OPTIONAL_HEADER64;



typedef struct _IMAGE_SECTION_HEADER {
    uint8_t  Name[8];             // Имя секции (например, ".text", ".data")
    union {
        uint32_t PhysicalAddress; // Физический адрес
        uint32_t VirtualSize;     // Фактический размер данных в памяти (до выравнивания)
    } Misc;
    uint32_t VirtualAddress;      // Относительный виртуальный адрес (RVA) секции в памяти
    uint32_t SizeOfRawData;       // Размер секции в файле (после выравнивания)
    uint32_t PointerToRawData;    // Файловое смещение (offset) к началу данных секции
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;     // Флаги, описывающие атрибуты секции (например, чтение, запись, исполнение)
} IMAGE_SECTION_HEADER, *PIMAGE_SECTION_HEADER;

typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    uint32_t OriginalFirstThunk;  // RVA на Import Lookup Table (ILT) (или 0)
    uint32_t TimeDateStamp;       // Если = 0, не используется
    uint32_t ForwarderChain;      // Обычно 0
    uint32_t Name;                // RVA строки: имя DLL
    uint32_t FirstThunk;          // RVA IAT (Import Address Table)
} IMAGE_IMPORT_DESCRIPTOR;

typedef union _IMAGE_THUNK_DATA32 {
    uint32_t ForwarderString;     // RVA
    uint32_t Function;            // RVA → реальная функция после загрузки
    uint32_t Ordinal;             // Используется, если IMAGE_ORDINAL_FLAG32 установлен
    uint32_t AddressOfData;       // RVA → IMAGE_IMPORT_BY_NAME
} IMAGE_THUNK_DATA32;

typedef union _IMAGE_THUNK_DATA64 {
    uint64_t ForwarderString;     // RVA
    uint64_t Function;            // RVA → адрес функции после загрузки
    uint64_t Ordinal;             
    uint64_t AddressOfData;       // RVA → IMAGE_IMPORT_BY_NAME
} IMAGE_THUNK_DATA64;

typedef struct _IMAGE_IMPORT_BY_NAME {
    uint16_t Hint;       // индекс в таблице экспорта DLL
    uint8_t  Name[1];    // ASCIIZ name (variable length)
} IMAGE_IMPORT_BY_NAME;



int print_coff_header(FILE *file,size_t start){
    COFF_HEADER coff;
    fseek(file,start,SEEK_SET);
    fread(&coff,sizeof(COFF_HEADER),1,file);
    char *name[] = {"Unknown","x86-32","x86-64","ARM 32-bit","ARMv7 (Thumb-2), Windows RT","ARM64 (Windows on ARM)","Itanium 64-bit"};
    unsigned int hex[] = {0x0000,0x014c,0x8664,0x01c0,0x01c4,0xaa64,0x0200};
    for(size_t i=0;i<sizeof(hex)/sizeof(hex[0]);i++){
        if(coff.Machine==hex[i]){
            printf("\t\tArchitecture:%s\n",name[i]);
            printf("\n");
            break;
        }
    }
    printf("\t\tNumber of sections:%u\n",coff.NumberOfSections);
    printf("\n");
    time_t t = (time_t)coff.TimeDateStamp;
    struct tm *utc_time = gmtime(&t);
    char timebuf[64];
    strftime(timebuf,sizeof(timebuf),"%Y-%m-%d %H:%M:%S", utc_time);
    printf("\t\tTime date stamp:%s\n",timebuf);
    printf("\n");
    printf("\t\tPointer to symbol table:0x%x\n",coff.PointerToSymbolTable);
    printf("\n");
    printf("\t\tNumber of symbols:%x\n",coff.NumberOfSymbols);
    return 0;
}

int print_imageoptional32(FILE *file,IMAGE_OPTIONAL_HEADER32 imop,size_t start){
    char *sub[]={"Unknown","Native API","Wing32 GUI","Win32 Console","OS/2","POSIX",
        "WINCE GUI","EFI APPLICATION","EFI BOOT SERVICE DRIVER",
        "EFI RUNTIME DRIVER","EFI ROM","XBOX","WINDOWS BOOT APP"};
    fseek(file,start,SEEK_SET);
    fread(&imop,sizeof(imop),1,file);
    printf("\t\tPE 32 | %x\n",imop.Magic);
    printf("\t\tAddress of entry point:0x%x\n",imop.AddressOfEntryPoint);
    printf("\t\tBase of code:0x%x\n",imop.BaseOfCode);
    printf("\t\tBase of data:0x%x\n",imop.BaseOfData);//PE32
    printf("\t\tImage base:0x%x\n",imop.ImageBase);
    printf("\t\tSize of image:%u\n",imop.SizeOfImage);
    for(uint16_t i=0;i<sizeof(sub)/sizeof(sub[0]);i++){
        if(i==imop.Subsystem){
            printf("\t\tSubsystem:%s\n",sub[(int)i]);
        }
    }
    printf("\t\t");
    char *directory[16] = {"EXPORT","IMPORT","RESOURCE","EXCEPTION","SECURITY","BASERELOC",
        "DEBUG","COPYRIGHT","GLOBALPTR","TLS","LOAD CONFIG","BOUND IMPORT",
        "Import Address Table","DELAY Import","COM Descriptor","Reserved"};
    for(int i=0;i<16;i++){
        uint32_t rva = imop.DataDirectory[i].VirtualAddress;
        uint32_t size = imop.DataDirectory[i].Size;
        if(rva!=0 || size!=0 ){
            printf("\t%7s:\t\t\t",directory[i]);
            printf("RVA:0x%x\t|",rva);
            printf("Size:%3d\n",size);
        }
    }
    return 0;
}
int print_imageoptional64(FILE *file,IMAGE_OPTIONAL_HEADER64 imop,size_t start){
    char *sub[]={"Unknown","Native API","Wing32 GUI","Win32 Console","OS/2","POSIX",
        "WINCE GUI","EFI APPLICATION","EFI BOOT SERVICE DRIVER",
        "EFI RUNTIME DRIVER","EFI ROM","XBOX","WINDOWS BOOT APP"};
    fseek(file,start,SEEK_SET);
    fread(&imop,sizeof(imop),1,file);
    printf("\t\tPE 32+| %x\n\n",imop.Magic);
    printf("\t\tAddress of entry point:0x%x\n\n",imop.AddressOfEntryPoint);
    printf("\t\tBase of code:0x%x\n\n",imop.BaseOfCode);
    printf("\t\tImage base:0x%llx\n\n",imop.ImageBase);
    printf("\t\tSize of image:%u\n\n",imop.SizeOfImage);
    for(uint16_t i=0;i<sizeof(sub)/sizeof(sub[0]);i++){
        if(i==imop.Subsystem){
            printf("\t\tSubsystem:%s\n\n",sub[(int)i]);
        }
    }
    char *directory[16] = {"EXPORT","IMPORT","RESOURCE","EXCEPTION","SECURITY","BASERELOC",
        "DEBUG","COPYRIGHT","GLOBALPTR","TLS","LOAD CONFIG","BOUND IMPORT",
        "Import Address Table","DELAY Import","COM Descriptor","Reserved"};
    for(int i=0;i<16;i++){
        uint32_t rva = imop.DataDirectory[i].VirtualAddress;
        uint32_t size = imop.DataDirectory[i].Size;
        if(rva!=0 || size!=0 ){
            printf("\t%s:\n",directory[i]);
            printf("\t\tRVA:0x%x\t",rva);
            printf("\t\tSize:%3d",size);
            printf("\n");
        }
    }
    return 0;
}
uint32_t print_sections(FILE *file, size_t coff_start, size_t section_start) {
    COFF_HEADER coff;
    fseek(file, coff_start, SEEK_SET);
    if (fread(&coff, sizeof(COFF_HEADER), 1, file) != 1) {
        printf("Error reading COFF Header.\n");
        return 1;
    }
    uint16_t section_number = coff.NumberOfSections;

    fseek(file, section_start, SEEK_SET);
    IMAGE_SECTION_HEADER section;
    char name_buffer[9];
    for (uint16_t i = 0; i < section_number; i++) {
        if (fread(&section, sizeof(IMAGE_SECTION_HEADER), 1, file) != 1) {
            printf("Error reading section header %d\n", i + 1);
            return 1;
        }
        strncpy(name_buffer, (char*)section.Name, 8);
        name_buffer[8] = '\0';

        printf("SECTION %d:\t%s\n", i + 1, name_buffer);
        printf("\t\tVirtual Size:\t\t%u (0x%x)\n", section.Misc.VirtualSize, section.Misc.VirtualSize);
        printf("\t\tVirtual Address:\t0x%x (RVA)\n", section.VirtualAddress);
        printf("\t\tSize of Raw Data:\t%u (0x%x)\n", section.SizeOfRawData, section.SizeOfRawData);
        printf("\t\tPointer to Raw Data:\t0x%x (File Offset)\n", section.PointerToRawData);
        printf("\t\tCharacteristics:\t0x%x\n", section.Characteristics);
        printf("\n");
    }
    return 0;
}
uint32_t rva_to_raw(uint32_t rva,IMAGE_SECTION_HEADER *curr_section,uint16_t number_of_sections){
    for(int i=0;i<number_of_sections;i++){
        if(rva>=curr_section[i].VirtualAddress && rva<(curr_section[i].VirtualAddress+curr_section[i].Misc.VirtualSize)){
            return (rva-curr_section[i].VirtualAddress)+curr_section[i].PointerToRawData;
        }
    }
    return 0;
}
uint32_t print_imports32(FILE *file,uint32_t image_dis_rva,uint16_t number_of_sections,IMAGE_SECTION_HEADER *section){
    //IMAGE IMPORT DESCRIPTOR rva
    //Raw address of IMPORT DESCRIPTOR
    uint32_t image_dis_raw = rva_to_raw(image_dis_rva,section,number_of_sections);
    fseek(file,image_dis_raw,SEEK_SET);
    //IMPORT DISC iteration
    IMAGE_IMPORT_DESCRIPTOR imp_disc;
    IMAGE_THUNK_DATA64 iat_or_ilt;
    //IMAGE_IMPORT_BY_NAME dll_or_func_name;
    while(1){
        fread(&imp_disc,sizeof(IMAGE_IMPORT_DESCRIPTOR),1,file);
        if(imp_disc.FirstThunk==0&&imp_disc.ForwarderChain==0&&imp_disc.Name==0&&imp_disc.OriginalFirstThunk==0&&imp_disc.TimeDateStamp==0) break;
        //RAW addresses of IAT,ILT,Name of dll
    
        uint32_t dll_name_raw = rva_to_raw(imp_disc.Name,section,number_of_sections);
        if(dll_name_raw==0) break;
        //take name of DLL
        char buffer[256] = {0};
        fseek(file, dll_name_raw, SEEK_SET);
        // Читаем до нулевого байта, а не фиксированные 255 байт
        for(int i = 0; i < 255; i++) {
            if(fread(&buffer[i], 1, 1, file) != 1) break;
            if(buffer[i] == '\0') break;
        }
        printf("DLL: %s\n", buffer);
        uint32_t ilt_rva = imp_disc.OriginalFirstThunk != 0 ?
                   imp_disc.OriginalFirstThunk :
                   imp_disc.FirstThunk;

        uint32_t ilt_raw = rva_to_raw(ilt_rva, section, number_of_sections);
        fseek(file,ilt_raw,SEEK_SET);
        while(1){
            fread(&iat_or_ilt,sizeof(IMAGE_THUNK_DATA64),1,file);
            if(iat_or_ilt.Ordinal == 0) break;
            if(iat_or_ilt.Ordinal & 0x8000000000000000) {
            // импорт по ординалу
                uint16_t ordinal = iat_or_ilt.Ordinal & 0xFFFF;
                printf("\t\t[Ordinal #%d]\n", ordinal);
            } else {
                uint32_t dll_func_name = rva_to_raw(iat_or_ilt.AddressOfData,section,number_of_sections);
                if(dll_func_name!=0){
                    fseek(file,dll_func_name,SEEK_SET);
                    uint16_t hint;
                    if(fread(&hint,sizeof(uint16_t),1,file)==1){
                        char buffer1[256]={0};
                        for(int i=0;i<255;i++){
                            fread(&buffer1[i],1,1,file);
                            if(buffer1[i]=='\0') break;
                        }
                        printf("\t\t%s\n",buffer1);
                    }
                }
            }
            ilt_raw+=sizeof(IMAGE_THUNK_DATA64);
            fseek(file,ilt_raw,SEEK_SET);
        }
        printf("\n");
        image_dis_raw+=sizeof(IMAGE_IMPORT_DESCRIPTOR);
        fseek(file,image_dis_raw,SEEK_SET);
    }
    return 0;
}
uint32_t print_imports64(FILE *file,uint32_t image_dis_rva,uint16_t number_of_sections,IMAGE_SECTION_HEADER *section){
    //IMAGE IMPORT DESCRIPTOR rva
    //Raw address of IMPORT DESCRIPTOR
    uint32_t image_dis_raw = rva_to_raw(image_dis_rva,section,number_of_sections);
    fseek(file,image_dis_raw,SEEK_SET);
    //IMPORT DISC iteration
    IMAGE_IMPORT_DESCRIPTOR imp_disc;
    IMAGE_THUNK_DATA32 iat_or_ilt;
    //IMAGE_IMPORT_BY_NAME dll_or_func_name;
    while(1){
        fread(&imp_disc,sizeof(IMAGE_IMPORT_DESCRIPTOR),1,file);
        if(imp_disc.FirstThunk==0&&imp_disc.ForwarderChain==0&&imp_disc.Name==0&&imp_disc.OriginalFirstThunk==0&&imp_disc.TimeDateStamp==0) break;
        //RAW addresses of IAT,ILT,Name of dll
    
        uint32_t dll_name_raw = rva_to_raw(imp_disc.Name,section,number_of_sections);
        if(dll_name_raw==0) break;
        //take name of DLL
        char buffer[256] = {0};
        fseek(file, dll_name_raw, SEEK_SET);
        // Читаем до нулевого байта, а не фиксированные 255 байт
        for(int i = 0; i < 255; i++) {
            if(fread(&buffer[i], 1, 1, file) != 1) break;
            if(buffer[i] == '\0') break;
        }
        printf("DLL: %s\n", buffer);
        uint32_t ilt_rva = imp_disc.OriginalFirstThunk != 0 ?
                   imp_disc.OriginalFirstThunk :
                   imp_disc.FirstThunk;

        uint32_t ilt_raw = rva_to_raw(ilt_rva, section, number_of_sections);
        fseek(file,ilt_raw,SEEK_SET);
        while(1){
            fread(&iat_or_ilt,sizeof(IMAGE_THUNK_DATA64),1,file);
            if(iat_or_ilt.Ordinal == 0) break;
            if(iat_or_ilt.Ordinal & 0x8000000000000000) {
            // импорт по ординалу
                uint16_t ordinal = iat_or_ilt.Ordinal & 0xFFFF;
                printf("\t\t[Ordinal #%d]\n", ordinal);
            } else {
                uint32_t dll_func_name = rva_to_raw(iat_or_ilt.AddressOfData,section,number_of_sections);
                if(dll_func_name!=0){
                    fseek(file,dll_func_name,SEEK_SET);
                    uint16_t hint;
                    if(fread(&hint,sizeof(uint16_t),1,file)==1){
                        char buffer1[256]={0};
                        for(int i=0;i<255;i++){
                            fread(&buffer1[i],1,1,file);
                            if(buffer1[i]=='\0') break;
                        }
                        printf("\t\t%s\n",buffer1);
                    }
                }
            }
            ilt_raw+=sizeof(IMAGE_THUNK_DATA64);
            fseek(file,ilt_raw,SEEK_SET);
        }
        printf("\n");
        image_dis_raw+=sizeof(IMAGE_IMPORT_DESCRIPTOR);
        fseek(file,image_dis_raw,SEEK_SET);
    }
    return 0;
}
int print_in_bytes(FILE *fptr){
    fseek(fptr, 0, SEEK_END);
    long file_size = ftell(fptr);
    fseek(fptr, 0, SEEK_SET);
    // Выделяем память под весь файл
    unsigned char *buffer = malloc(file_size);
    if (buffer == NULL) {
        printf("Memory allocation failed\n");
        fclose(fptr);
        return 1;
    }
    size_t bytes_read = fread(buffer, 1, file_size, fptr);
    if(bytes_read){
        for (int i = 0; i < bytes_read; i++) {
            printf("%02X ", buffer[i]);
            if ((i + 1) % 16 == 0) printf("\n");
        }
    }
    free(buffer);
    return 0;
}


int main(int argc,char *argv[]){
    if(argc<2) return 1;
    char *path=argv[1];
    FILE * file;
    file = fopen(path,"rb");
    if (file==NULL) {
        printf("Something went wrong!Please check your path");
    }
    size_t section_start;
    //IMAGE DOS HEADER PART
    IMAGE_DOS_HEADER dos;
    fread(&dos,sizeof(IMAGE_DOS_HEADER),1,file);
    printf("-------------IMAGE DOS HEADER----------\n");
    printf("\t\tMagic number:%x\n\n",dos.e_magic);
    printf("\t\tPE header:%x\n\n",dos.e_lfanew);

    //COFF HEADER PART
    size_t coff_start = dos.e_lfanew+4;
    printf("------------COFF HEADER--------------\n");
    print_coff_header(file,coff_start);

    //IMAGE OPTIONAL HEADER PART
    size_t imageopt_start = coff_start+sizeof(COFF_HEADER);
    uint16_t magic;
    fseek(file,imageopt_start,SEEK_SET);
    fread(&magic,sizeof(uint16_t),1,file);
    printf("-----------IMAGE OPTIONAL HEADER-------------\n");

    COFF_HEADER coff;
    fseek(file, coff_start, SEEK_SET);
    fread(&coff, sizeof(COFF_HEADER), 1, file);
    IMAGE_OPTIONAL_HEADER32 imop32;
    IMAGE_OPTIONAL_HEADER64 imop64;
    if(magic==0x10b){
        print_imageoptional32(file,imop32,imageopt_start);
        section_start = imageopt_start+coff.SizeOfOptionalHeader;
    }
    else if(magic==0x20b){
        print_imageoptional64(file,imop64,imageopt_start);
        section_start = imageopt_start+coff.SizeOfOptionalHeader;
    }
    else printf("Unknown magic number");
    //IMAGE SECTION HEADER PART
    printf("--------------IMAGE SECTION HEADER-------------\n");
    print_sections(file,coff_start,section_start);
    //IMAGE IMPORT DESCRIPTOR
    printf("---------------IMPORT HEADER------------\n");
    fseek(file, section_start, SEEK_SET);  
    IMAGE_SECTION_HEADER *section = malloc(coff.NumberOfSections*sizeof(IMAGE_SECTION_HEADER));
    for(int i = 0; i < coff.NumberOfSections; i++) {
        if(fread(&section[i], sizeof(IMAGE_SECTION_HEADER), 1, file) != 1) {
            printf("Error reading section %d for imports\n", i);
            free(section);
            fclose(file);
            return 1;
        }
    }
    if(magic==0x10b){
        IMAGE_OPTIONAL_HEADER32 image_opt;
        fseek(file,imageopt_start,SEEK_SET);
        fread(&image_opt,sizeof(IMAGE_OPTIONAL_HEADER32),1,file);
        print_imports32(file,image_opt.DataDirectory[1].VirtualAddress,coff.NumberOfSections,section);
    }
    else if(magic==0x20b){
        IMAGE_OPTIONAL_HEADER64 image_opt;
        fseek(file,imageopt_start,SEEK_SET);
        fread(&image_opt,sizeof(IMAGE_OPTIONAL_HEADER64),1,file);
        print_imports64(file,image_opt.DataDirectory[1].VirtualAddress,coff.NumberOfSections,section);
    }
    else printf("Unknown magic number");
    print_in_bytes(file);
    fclose(file);
}
