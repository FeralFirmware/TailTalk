[![I sell on Tindie](https://static.tindie.com/badges/tindie-mediums.png)](https://www.tindie.com/stores/feralfirmware/?ref=offsite_badges&utm_source=sellers_FeralFirmware&utm_medium=badges&utm_campaign=badge_medium)

## Overview
InkTalk is a modern LocalTalk adapter for vintage Apple printers that can emulate the 
functionality of the original adapters and option cards for StyleWriter and ImageWriter printers. It runs completely standalone from a host as well, running an embedded version of TailTalk.

It builds on my previous device [TashTalk USB](/TashTalkUSB/) (itself based on [Tashtari's work](https://github.com/lampmerchant/tashtalk))
and the [tashtalk-pico project](https://github.com/hanshuebner/tashtalk-pico).

I wanted it to be a cost effective way for folks to get their printers usable on LocalTalk, and 
use it with TailTalk. To an original Macintosh, InkTalk appears as the original card/adapter without
any extra software to be installed on them. 

InkTalk is a polyglot and can be reconfigured to emulate each printer adapter type without any
hardware changes (One model does it all :) ). The current way to change it is via "Network Explorer" on TailTalk desktop.

## Hardware
For the LocalTalk and Printer ports it uses the same SN65HVD1473 transceiver as TashTalk USB and so can work with or without LocalTalk dongles. 

It's a fairly simple design, with the only "extra" bit from TashTalk USB is hardware to monitor the HSKi line from the printer. 

On an ImageWriter, HSKi is used for flow control so we slow our data sending in time with the printers signals. On a StyleWriter it is used as a "fast-clock" mode, where the original SCC on a Macintosh receives an external clock signal on this line to achieve a much higher baud rate than normally possible (750KHz clock on the later Colour StyleWriters).

LaserWriters like the Personal 300 also use the HSKi clock line in a similar fashion.

The board was designed in KiCAD and the design itself is licensed under CC BY-NC-SA. 

## Firmware
The internal software follows the same pattern as TashTalk Pico did where one core is dedicated to LocalTalk networking, and the other is for the rest. On InkTalk this second core is where the AppleTalk stack lives. 

The firmware can be found under [firmware/](/InkTalk/firmware/). New releases are posted
periodically to the Release page, same as desktop TailTalk.

To update the firmware, hold the "Boot" push button down on InkTalk as you plug it in to your
computer and the RP2040 should appear as a flash drive to your host. Download the lastest UF2 
firmware and drag-n-drop on to the device and it should automatically reload in to the newer firmware.

The RP2040 debug pins are brought out to a TagConnect TC2030 No-Legs pogo pad.

## Printer Compatibility
InkTalk supports the following printers:

ImageWriters:
- II
- LQ

StyleWriters:
- Original
- II
- 1200
- 1500
- 2200
- 2400

Work is ongoing for:
- Personal LaserWriter 300