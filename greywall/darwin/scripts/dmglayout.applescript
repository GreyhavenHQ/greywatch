-- Lays out the mounted DMG window: icon view, custom background, and icon
-- positions (top-left coords matching scripts/dmgbg.swift).
-- Usage: osascript dmglayout.applescript <volumeName> <appName>
on run argv
    set vol to item 1 of argv
    set appName to item 2 of argv
    tell application "Finder"
        tell disk vol
            open
            set current view of container window to icon view
            set toolbar visible of container window to false
            set statusbar visible of container window to false
            set the bounds of container window to {200, 120, 800, 520}
            set opts to the icon view options of container window
            set arrangement of opts to not arranged
            set icon size of opts to 96
            set text size of opts to 12
            set background picture of opts to file ".background:bg.png"
            set position of item appName of container window to {150, 205}
            set position of item "Applications" of container window to {450, 205}
            update without registering applications
            delay 1
            close
        end tell
    end tell
end run
