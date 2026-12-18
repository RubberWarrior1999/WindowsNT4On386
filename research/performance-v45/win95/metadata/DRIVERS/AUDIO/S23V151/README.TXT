[Subject]:
           Magic S23 Plug and Play sound card ver 2.30 driver for windows 95.
           (Based on Pre_Release Crystal 1.51 Driver)

[Install]: 
       Install Magic S23 card for Win'95 .
       (a) Removing all sound card driver first if you have installed any 
           sound card drivers before :
           If you have installed the Magic S23 driver or any other 
           sound card driver , please uninstall these sound card
           driver before install the new Magic S23 card's driver.
           Please follow the [Unistall] section for detailed instruction .
      
       (b) Insert Magic S23 card , then power on the machine :
           After inserting the Magic S23 card to your machine , then power 
           on your machine . 

       (c) Insert Magic S23 setup disk :
           Because the Magic S23 card's Plug and Play property , windows 95
           will auto detect the Magic S23 card . During installation ,you 
           will see some pictures below :
           (1) Windows 95 will auto create the information for Magic S23 card .
           (2) You will see a picture for three choices . And the default 
               is setting to " Driver from disk provided by hardware manufacture " .
          *(3) Click "OK" . Then you'll see another picture asking you to 
               insert the Magic S23 card setup disk. 
          *(4) Please insert the Magic S23 setup disk or browsing the path
               where the file "install.inf" is .  ( e.g. A:\ )
          *(5) Click "OK" .
           (6) Then win95 will copy files from the source disk .
               And the system will auto detect for "Gameport joystick ",
               "Acer Magic S23 Audio control registers" , "MPU-401 compatible" .
               ,and it'll autoload and create the related driver and information .
        
       (d) After completing the setup program , you can play sound without 
           restarting your machine . 

[Unistall]:  
    Method 1:
            If you want to unistall the Magic S23 card driver :
            From the "Control Panel", double click the " Add/Remove Programs"
            then double click " Uninstall the Magic S23 PnP Audio driver" .
 Or Method 2:
          (A) If you want to unistall the Magic S23 card driver :
           1. In the "Windows\Rem_S23\" path , you can find file "rem_s23.inf" .
           2. Right click mouse button , select "Install" .
           3. You've done the unistall process .
              It will remove all S23 card's information stored in the registry .
              And it will remove "cs32mix.exe" and some *.ini file for S23 card.
          (B) If you want remove other sound card driver :
              Open the "Control Panel" , double click the "System" ,select the
              "Device" , double click on the "Sound card device" , remove all
              the device driver attached in the directory . 
          (C) After the unistall process as before , check the System Device 
              Manager (as B process) , you won't see the "Sound card devive"
              in the "Device Manager" .
          (D) The "csfm.drv" and "cs32ba11.drv" files can't be deleted under
              windows mode . So you'd better return to real MS_DOS mode to 
              removed the two files for Magic S23 card .
                               
