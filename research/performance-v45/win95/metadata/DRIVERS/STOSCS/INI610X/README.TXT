


	/*******************************************************************
        *                   Initio INI-6100/6102                          *
	*                  Windows 95 device driver                        *
	********************************************************************/

   FILES YOU NEED:
   -------------------------------------------------------------------------
         Information script files for installation: ini610.inf.
         Miniport device driver: ini610.mpd.

   INSTALLATION:
   -------------------------------------------------------------------------
   A: New Windows 95 installation:
   B. Adding INI-6100/6102 to an existing Windows 95:
   C. Updating device driver:


   A: New Windows 95 installation:
	 =============================

	 1. Access Windows 95 CD ROM from DOS prompt or Microsoft Windows
		file manager, run SETUP.EXE to finish installing Windows 95
		operating system to hard disk.

	 2. After Windows 95 session is established, from Windows 95 desktop
		select "My Computer/Control Panel/System/Device Manager/Other-
		devices/PCI SCSI Bus Controller".

	 3. Click "Driver" tab, then click "Change Driver" tab.

	 4. Double click "SCSI controllers", click "Have Disk".

         5. Type in "A:\win95", insert Initio INI-6100/6102 driver disk 1, click
		"OK".

         6. Select "Initio INI-6100/6102 Host Adapter", click "OK", Windows 95
                will copy ini610.MPD to your hard disk and reboot to complete
		driver installation.


   B. Adding INI-6100/6102 to an existing Windows 95:
	 ================================================

	 1. Boot up Windows 95.

	 2. When Windows 95 display
	 +----------------------------------------------------------------+
	 |  New Hardware Found                                            |
	 |  PCI SCSI Bus Controller                                       |
	 |  Select which driver you want to install for your new hardware:|
	 |  * Driver from disk provided by hardware manufacture           |
	 |  OK   Cancel   Help                                            |
	 +----------------------------------------------------------------+
		Click "OK".

	 3. When Windows 95 display
	 +----------------------------------------------------------------+
	 |  Install From Disk                                             |
	 |  Insert the manufactures's installation disk into the drive    |
	 |  selected, and then click OK                                   |
	 |  Copy manufacture's files from                                 |
	 |  A:\WIN95                                                            |
	 +----------------------------------------------------------------+
		Insert this disk into drive A: and Click "OK".

                WIndows 95 will interpret ini610.inf script files and load
                ini610.mpd driver to win95/system/iosubsys directory.
		( Here we assume win95 is the root directory for WIndows 95).

	 4. When Windows 95 display
	 +-----------------------------------------------------------------+
	 |  System Settings Changes                                        |
	 |  To finish setting up your new hardware, you must restart your  |
	 |  computer.                                                      |
	 |  Do you want to restart your computer now ?                     |
	 |  Yes    No                                                      |
	 +-----------------------------------------------------------------+
		Remove diskette from drive A: and Click "Yes".

   C. Updating device driver:
	 =============================

	 1. On the Windows 95 desktop, select "My Computer/Control Panel/System
                /Device Manager/SCSI Controller/Initio INI-6100/6102 Host Adapter".

	 2. Clcik "Driver" tab, then clcik "Change Driver" tab.

         3. Type "A:\win95", insert Initio INI-6100/6102 driver disk 1 into floppy
		drive A:, click "OK", Windows 95 will copy the new device driver
		into your hard disk.


