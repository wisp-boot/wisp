wisp-modules 2
builtin	builtin_thing
module	aes	kernel/crypto/aes.ko				crypto-aes
module	base	kernel/drivers/base.ko				
module	crc32c_generic	kernel/crypto/crc32c_generic.ko				crypto-crc32c crc32c
module	crc32c_intel	kernel/arch/x86/crypto/crc32c-intel.ko				crypto-crc32c crc32c cpu:type:x86,ven*fam*mod*:feature:*0094*
module	ext4	kernel/fs/ext4.ko	mid	crc32c_generic		fs-ext4 fs-ext3
module	helper	kernel/drivers/net/helper.ko				
module	mid	kernel/drivers/mid.ko	base	aes	helper	
module	netfs	kernel/fs/netfs.ko	helper			
module	tpm	kernel/drivers/char/tpm.ko				acpi*:MSFT0101:* of:N*T*Ctcg,tpm-tis-i2c
load	ext4
load	aes
