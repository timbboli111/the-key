package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/crypto/argon2"
)

const (
	defaultVaultDir = "."
	permUserOnly    = 0600
	magicNumber     = 0x53464C54
	vaultVersion    = 1
	headerSize      = 4 + 2 + 16 + 32
	argon2Time      = 3
	argon2Memory    = 64 * 1024
	argon2Threads   = 4
	argon2KeyLen    = 32
	saltLen         = 16
	minPasswordLen  = 6
	loginDelay      = 2 * time.Second
	maxLoginAttempts = 5
)

var (
	consoleReader    = bufio.NewReader(os.Stdin)
	currentVaultFile string
)

var (
	ErrWrongPassword    = errors.New("wrong password")
	ErrVaultCorrupted   = errors.New("vault file is corrupted or modified")
	ErrFileTooShort     = errors.New("vault file is too short")
	ErrInvalidMagic     = errors.New("invalid magic number")
	ErrUnsupportedVer   = errors.New("unsupported vault version")
	ErrPasswordTooShort = errors.New("password must be at least 6 characters")
	ErrPasswordMismatch = errors.New("passwords do not match")
	ErrNoteEmpty        = errors.New("note cannot be empty")
	ErrInvalidIndex     = errors.New("invalid note index")
	ErrNoNotes          = errors.New("no notes found")
	ErrChecksumMismatch = errors.New("checksum mismatch - file may be corrupted")
	ErrVaultEmpty       = errors.New("vault is empty")
	ErrVaultExists      = errors.New("vault file already exists")
	ErrVaultNotFound    = errors.New("vault file not found")
	ErrInvalidFilename  = errors.New("invalid filename")
)

func readPasswordFromConsole(prompt string) ([]byte, error) {
	fmt.Print(prompt)
	handle := syscall.Handle(os.Stdin.Fd())
	inputBuffer := make([]byte, 256)

	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	virtualLock := kernel32.NewProc("VirtualLock")
	virtualUnlock := kernel32.NewProc("VirtualUnlock")

	virtualLock.Call(uintptr(unsafe.Pointer(&inputBuffer[0])), uintptr(len(inputBuffer)))

	defer func() {
		virtualUnlock.Call(uintptr(unsafe.Pointer(&inputBuffer[0])), uintptr(len(inputBuffer)))
		for i := range inputBuffer {
			inputBuffer[i] = 0
		}
		runtime.KeepAlive(&inputBuffer)
	}()

	n, err := syscall.Read(handle, inputBuffer)
	if err != nil {
		return nil, err
	}

	data := inputBuffer[:n]
	for len(data) > 0 && (data[len(data)-1] == '\n' || data[len(data)-1] == '\r') {
		data = data[:len(data)-1]
	}

	result := make([]byte, len(data))
	copy(result, data)

	return result, nil
}

func deriveKey(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

func wipeBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
	runtime.KeepAlive(&data)
}

func sanitizeFilename(name string) string {
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return -1
	}, name)
	return name
}

func getVaultPath(name string) string {
	sanitized := sanitizeFilename(name)
	return fmt.Sprintf("%s.enc", sanitized)
}

func vaultExists(name string) bool {
	path := getVaultPath(name)
	_, err := os.Stat(path)
	return err == nil
}

func listVaultFiles() []string {
	files, err := os.ReadDir(defaultVaultDir)
	if err != nil {
		return nil
	}

	var vaults []string
	for _, f := range files {
		if !f.IsDir() && strings.HasSuffix(f.Name(), ".enc") {
			name := strings.TrimSuffix(f.Name(), ".enc")
			vaults = append(vaults, name)
		}
	}
	return vaults
}

func createVaultHeader(salt []byte, payload []byte) []byte {
	header := make([]byte, headerSize)
	binary.BigEndian.PutUint32(header[0:4], magicNumber)
	binary.BigEndian.PutUint16(header[4:6], vaultVersion)
	copy(header[6:22], salt)

	payloadHash := sha256.Sum256(payload)
	copy(header[22:54], payloadHash[:])

	return header
}

func parseVaultHeader(data []byte) (version uint16, salt []byte, payload []byte, err error) {
	if len(data) < headerSize+12 {
		err = ErrFileTooShort
		return
	}

	magic := binary.BigEndian.Uint32(data[0:4])
	if magic != magicNumber {
		err = ErrInvalidMagic
		return
	}

	version = binary.BigEndian.Uint16(data[4:6])
	if version != vaultVersion {
		err = ErrUnsupportedVer
		return
	}

	salt = make([]byte, saltLen)
	copy(salt, data[6:22])

	expectedChecksum := make([]byte, 32)
	copy(expectedChecksum, data[22:54])

	payload = data[headerSize:]
	actualChecksum := sha256.Sum256(payload)

	if subtle.ConstantTimeCompare(expectedChecksum, actualChecksum[:]) != 1 {
		err = ErrChecksumMismatch
		return
	}

	return
}

func encryptData(plaintext []byte, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	result := make([]byte, len(nonce)+len(ciphertext))
	copy(result[:len(nonce)], nonce)
	copy(result[len(nonce):], ciphertext)

	return result, nil
}

func decryptData(data []byte, key []byte) ([]byte, error) {
	if len(data) < 12 {
		return nil, ErrFileTooShort
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, ErrFileTooShort
	}
	nonce := data[:nonceSize]
	ciphertext := data[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrVaultCorrupted
	}

	return plaintext, nil
}

func saveVault(plaintext []byte, password []byte, vaultName string) error {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}

	key := deriveKey(password, salt)
	defer wipeBytes(key)

	encrypted, err := encryptData(plaintext, key)
	if err != nil {
		return err
	}

	header := createVaultHeader(salt, encrypted)

	result := make([]byte, len(header)+len(encrypted))
	copy(result[:len(header)], header)
	copy(result[len(header):], encrypted)

	vaultPath := getVaultPath(vaultName)

	tmpFile := vaultPath + ".tmp"
	if err := os.WriteFile(tmpFile, result, permUserOnly); err != nil {
		return err
	}
	return os.Rename(tmpFile, vaultPath)
}

func loadVault(password []byte, vaultName string) ([]byte, error) {
	vaultPath := getVaultPath(vaultName)
	
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrVaultNotFound
		}
		return nil, err
	}

	_, salt, payload, err := parseVaultHeader(data)
	if err != nil {
		return nil, err
	}

	key := deriveKey(password, salt)
	defer wipeBytes(key)

	plaintext, err := decryptData(payload, key)
	if err != nil {
		return nil, ErrWrongPassword
	}

	return plaintext, nil
}

func verifyPassword(password []byte, vaultName string) (bool, error) {
	_, err := loadVault(password, vaultName)
	if err == ErrWrongPassword {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func welcomeScreen() ([]byte, error) {
	clearScreen()
	
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║                                                          ║")
	fmt.Println("  ║                   SECRET VAULT v2.0                       ║")
	fmt.Println("  ║                 Encrypted Note Manager                    ║")
	fmt.Println("  ║                                                          ║")
	fmt.Println("  ╠══════════════════════════════════════════════════════════╣")
	fmt.Println("  ║                                                          ║")
	fmt.Println("  ║  [1] SIGN IN  - Open existing vault                      ║")
	fmt.Println("  ║  [2] SIGN UP  - Create new vault                         ║")
	fmt.Println("  ║  [3] LIST    - Show all vault files                      ║")
	fmt.Println("  ║  [4] EXIT                                              ║")
	fmt.Println("  ║                                                          ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Print("  [INPUT] Select option (1-4): ")

	var choice string
	fmt.Scanln(&choice)

	switch choice {
	case "1":
		return signIn()
	case "2":
		return signUp()
	case "3":
		listVaults()
		fmt.Println()
		fmt.Print("  Press Enter to continue...")
		consoleReader.ReadString('\n')
		return welcomeScreen()
	case "4":
		fmt.Println("\n  👋 Goodbye!")
		os.Exit(0)
		return nil, nil
	default:
		fmt.Println("\n  [!] Invalid option!")
		time.Sleep(1 * time.Second)
		return welcomeScreen()
	}
}

func signIn() ([]byte, error) {
	clearScreen()
	
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║                   SIGN IN                                ║")
	fmt.Println("  ║            Open Your Existing Vault                      ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Println("  💡 Tips: Just type the vault name without '.enc' extension")
	fmt.Println("     Example: 'mysecrets' for file 'mysecrets.enc'")
	fmt.Println()

	vaults := listVaultFiles()
	if len(vaults) > 0 {
		fmt.Println("  📁 Available vaults:")
		for _, v := range vaults {
			fmt.Printf("     • %s.enc\n", v)
		}
		fmt.Println()
	}

	fmt.Print("  📁 Vault name: ")
	vaultName, err := consoleReader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	vaultName = strings.TrimSpace(vaultName)

	if vaultName == "" {
		fmt.Println("\n  [!] Vault name cannot be empty!")
		time.Sleep(1 * time.Second)
		return signIn()
	}

	if !vaultExists(vaultName) {
		fmt.Printf("\n  ❌ Vault '%s.enc' not found!\n", vaultName)
		fmt.Println("  💡 Use SIGN UP to create a new vault.")
		time.Sleep(2 * time.Second)
		return welcomeScreen()
	}

	failedAttempts := 0
	for {
		password, err := readPasswordFromConsole("  🔑 Password: ")
		if err != nil {
			return nil, err
		}

		valid, verifyErr := verifyPassword(password, vaultName)
		if verifyErr != nil {
			fmt.Printf("\n  ❌ ERROR: %v\n", verifyErr)
			wipeBytes(password)
			time.Sleep(1 * time.Second)
			return welcomeScreen()
		}

		if valid {
			currentVaultFile = vaultName
			fmt.Println()
			fmt.Printf("  ✅ Vault '%s.enc' opened successfully!\n", vaultName)
			time.Sleep(1 * time.Second)
			return password, nil
		}

		wipeBytes(password)
		failedAttempts++
		fmt.Println("\n  ❌ ACCESS DENIED! Wrong password.")

		if failedAttempts >= maxLoginAttempts {
			fmt.Printf("  [!] Too many failed attempts. Please wait %v...\n", loginDelay)
			time.Sleep(loginDelay)
			failedAttempts = 0
		} else {
			time.Sleep(1 * time.Second)
		}
	}
}

func signUp() ([]byte, error) {
	clearScreen()
	
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║                   SIGN UP                                ║")
	fmt.Println("  ║            Create Your New Vault                         ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Println("  💡 Tips: Just type the vault name without '.enc' extension")
	fmt.Println("     Example: 'mysecrets' will create 'mysecrets.enc'")
	fmt.Println()

	fmt.Print("  📁 New vault name: ")
	vaultName, err := consoleReader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	vaultName = strings.TrimSpace(vaultName)

	if vaultName == "" {
		fmt.Println("\n  [!] Vault name cannot be empty!")
		time.Sleep(1 * time.Second)
		return signUp()
	}

	sanitized := sanitizeFilename(vaultName)
	if sanitized == "" {
		fmt.Println("\n  [!] Invalid vault name! Use letters, numbers, dash, or underscore.")
		time.Sleep(1 * time.Second)
		return signUp()
	}

	if vaultExists(sanitized) {
		fmt.Printf("\n  ❌ Vault '%s.enc' already exists!\n", sanitized)
		fmt.Println("  💡 Use SIGN IN to open it, or choose a different name.")
		time.Sleep(2 * time.Second)
		return signUp()
	}

	fmt.Println()
	fmt.Println("  [!] Password must be at least 6 characters.")
	fmt.Println("  [!] You will need this password every time you open this vault.")
	fmt.Println()

	password, err := readPasswordFromConsole("  🔑 Enter password: ")
	if err != nil {
		return nil, err
	}

	if len(password) < minPasswordLen {
		wipeBytes(password)
		fmt.Println("\n  ❌ Password must be at least 6 characters!")
		time.Sleep(1 * time.Second)
		return signUp()
	}

	confirm, err := readPasswordFromConsole("  🔑 Confirm password: ")
	if err != nil {
		wipeBytes(password)
		return nil, err
	}

	if subtle.ConstantTimeCompare(password, confirm) != 1 {
		wipeBytes(password)
		wipeBytes(confirm)
		fmt.Println("\n  ❌ Passwords do not match!")
		time.Sleep(1 * time.Second)
		return signUp()
	}

	wipeBytes(confirm)

	if err := saveVault([]byte{}, password, sanitized); err != nil {
		wipeBytes(password)
		fmt.Printf("\n  ❌ ERROR: Failed to create vault: %v\n", err)
		time.Sleep(2 * time.Second)
		return welcomeScreen()
	}

	currentVaultFile = sanitized

	fmt.Println()
	fmt.Printf("  ✅ Vault '%s.enc' created successfully!\n", sanitized)
	fmt.Println("  🔐 Please remember your password. There is NO recovery option.")
	time.Sleep(2 * time.Second)

	return password, nil
}

func listVaults() {
	clearScreen()
	
	vaults := listVaultFiles()
	
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║              AVAILABLE VAULTS                            ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()
	
	if len(vaults) == 0 {
		fmt.Println("  📝 No vault files found.")
		fmt.Println("  💡 Use SIGN UP to create your first vault!")
	} else {
		for i, v := range vaults {
			fmt.Printf("  [%d] %s.enc\n", i+1, v)
		}
		fmt.Printf("\n  📊 Total: %d vault(s)\n", len(vaults))
	}
}

func clearScreen() {
	cmd := exec.Command("cmd", "/c", "cls")
	cmd.Stdout = os.Stdout
	cmd.Run()
}

func printMenu() {
	clearScreen()
	
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║              SECRET VAULT v2.0                            ║")
	fmt.Printf("  ║           Current: %-38s ║\n", currentVaultFile+".enc")
	fmt.Println("  ╠══════════════════════════════════════════════════════════╣")
	fmt.Println("  ║  [1] View All Notes                                      ║")
	fmt.Println("  ║  [2] Add New Note                                        ║")
	fmt.Println("  ║  [3] Delete Note                                         ║")
	fmt.Println("  ║  [4] Search Notes                                        ║")
	fmt.Println("  ║  [5] Export Encrypted Backup                             ║")
	fmt.Println("  ║  [6] Copy Note to Clipboard                              ║")
	fmt.Println("  ║  [7] Switch Vault                                        ║")
	fmt.Println("  ║  [8] Lock & Exit                                         ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Print("  [INPUT] Select option (1-8): ")
}

func main() {
	password, err := welcomeScreen()
	if err != nil || password == nil {
		if err != nil {
			fmt.Printf("\n  ❌ ERROR: %v\n", err)
		}
		return
	}
	defer wipeBytes(password)

	fmt.Println("\n  ✅ ACCESS GRANTED! Vault decrypted successfully.")
	time.Sleep(1 * time.Second)

	for {
		printMenu()
		var choice string
		fmt.Scanln(&choice)

		switch choice {
		case "1":
			viewNotes(password)
		case "2":
			addNote(password)
		case "3":
			deleteNote(password)
		case "4":
			searchNotes(password)
		case "5":
			exportBackup()
		case "6":
			copyNote(password)
		case "7":
			wipeBytes(password)
			password, err = welcomeScreen()
			if err != nil || password == nil {
				return
			}
		case "8":
			fmt.Println("\n  🔒 Vault locked. Goodbye!")
			return
		default:
			fmt.Println("\n  [!] Invalid option!")
			time.Sleep(1 * time.Second)
		}
	}
}

func viewNotes(password []byte) {
	plaintext, err := loadVault(password, currentVaultFile)
	if err != nil {
		if err == ErrVaultNotFound {
			fmt.Println("\n  📝 Vault is empty or not found.")
			waitEnter()
			return
		}
		fmt.Printf("\n  ❌ ERROR: %v\n", err)
		waitEnter()
		return
	}
	defer wipeBytes(plaintext)

	notes := strings.Split(string(plaintext), "\n")
	
	clearScreen()
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║              YOUR NOTES                                  ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()
	
	count := 1
	hasNotes := false
	for _, note := range notes {
		if note != "" {
			fmt.Printf("  [%d] %s\n", count, note)
			count++
			hasNotes = true
		}
	}
	
	if !hasNotes {
		fmt.Println("  📝 No notes yet. Add one!")
	}
	
	waitEnter()
}

func addNote(password []byte) {
	fmt.Print("\n  📝 Enter new note: ")
	note, err := consoleReader.ReadString('\n')
	if err != nil {
		fmt.Println("\n  ❌ ERROR: Failed to read input!")
		waitEnter()
		return
	}
	note = strings.TrimSpace(note)
	if note == "" {
		fmt.Println("\n  [!] Note cannot be empty!")
		waitEnter()
		return
	}

	var allNotes []byte
	existingData, err := loadVault(password, currentVaultFile)
	if err == nil {
		allNotes = existingData
		defer wipeBytes(allNotes)
	} else if err != ErrVaultNotFound {
		fmt.Printf("\n  ❌ ERROR: %v\n", err)
		waitEnter()
		return
	}

	allNotes = append(allNotes, []byte(note+"\n")...)

	if err := saveVault(allNotes, password, currentVaultFile); err != nil {
		fmt.Println("\n  ❌ ERROR: Failed to save note!")
		waitEnter()
		return
	}
	fmt.Println("\n  ✅ Note saved successfully!")
	waitEnter()
}

func deleteNote(password []byte) {
	viewNotes(password)

	plaintext, err := loadVault(password, currentVaultFile)
	if err != nil {
		if err == ErrVaultNotFound {
			return
		}
		fmt.Printf("\n  ❌ ERROR: %v\n", err)
		waitEnter()
		return
	}
	defer wipeBytes(plaintext)

	notes := strings.Split(string(plaintext), "\n")

	fmt.Print("\n  🗑️ Enter note number to delete (0 to cancel): ")
	var idx int
	fmt.Scanln(&idx)
	
	if idx == 0 {
		return
	}
	idx--

	count := 0
	var newNotes []string
	deleted := false
	for _, n := range notes {
		if n != "" {
			if count == idx && !deleted {
				deleted = true
				count++
				continue
			}
			newNotes = append(newNotes, n)
			count++
		} else {
			newNotes = append(newNotes, n)
		}
	}

	if !deleted {
		fmt.Println("\n  [!] Invalid note number!")
		waitEnter()
		return
	}

	newData := []byte(strings.Join(newNotes, "\n"))

	if err := saveVault(newData, password, currentVaultFile); err != nil {
		fmt.Println("\n  ❌ ERROR: Failed to update vault!")
		waitEnter()
		return
	}
	fmt.Println("\n  ✅ Note deleted!")
	waitEnter()
}

func searchNotes(password []byte) {
	fmt.Print("\n  🔍 Enter search keyword: ")
	keyword, err := consoleReader.ReadString('\n')
	if err != nil {
		fmt.Println("\n  ❌ ERROR: Failed to read input!")
		waitEnter()
		return
	}
	keyword = strings.TrimSpace(strings.ToLower(keyword))
	if keyword == "" {
		fmt.Println("\n  [!] Search keyword cannot be empty!")
		waitEnter()
		return
	}

	plaintext, err := loadVault(password, currentVaultFile)
	if err != nil {
		if err == ErrVaultNotFound {
			fmt.Println("\n  📝 No notes found.")
			waitEnter()
			return
		}
		fmt.Printf("\n  ❌ ERROR: %v\n", err)
		waitEnter()
		return
	}
	defer wipeBytes(plaintext)

	notes := strings.Split(string(plaintext), "\n")
	
	clearScreen()
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║              SEARCH RESULTS                              ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	found := false
	count := 1
	for _, note := range notes {
		if note != "" && strings.Contains(strings.ToLower(note), keyword) {
			fmt.Printf("  [%d] %s\n", count, note)
			found = true
			count++
		}
	}
	if !found {
		fmt.Println("  No matching notes found.")
	}
	
	waitEnter()
}

func exportBackup() {
	vaultPath := getVaultPath(currentVaultFile)
	
	srcData, err := os.ReadFile(vaultPath)
	if err != nil {
		fmt.Println("\n  ❌ ERROR: No vault file to export!")
		waitEnter()
		return
	}

	exportFile := fmt.Sprintf("%s_backup_%s.enc", currentVaultFile, time.Now().Format("20060102_150405"))
	if err := os.WriteFile(exportFile, srcData, permUserOnly); err != nil {
		fmt.Println("\n  ❌ ERROR: Failed to export backup!")
		waitEnter()
		return
	}

	fmt.Printf("\n  ✅ Backup exported to: %s\n", exportFile)
	waitEnter()
}

func copyNote(password []byte) {
	plaintext, err := loadVault(password, currentVaultFile)
	if err != nil {
		if err == ErrVaultNotFound {
			fmt.Println("\n  📝 No notes found.")
			waitEnter()
			return
		}
		fmt.Printf("\n  ❌ ERROR: %v\n", err)
		waitEnter()
		return
	}
	defer wipeBytes(plaintext)

	notes := strings.Split(string(plaintext), "\n")
	
	clearScreen()
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════════════╗")
	fmt.Println("  ║              SELECT NOTE TO COPY                         ║")
	fmt.Println("  ╚══════════════════════════════════════════════════════════╝")
	fmt.Println()
	
	count := 1
	validNotes := make([]string, 0)
	for _, note := range notes {
		if note != "" {
			fmt.Printf("  [%d] %s\n", count, note)
			validNotes = append(validNotes, note)
			count++
		}
	}
	
	if len(validNotes) == 0 {
		fmt.Println("\n  📝 No notes available to copy.")
		waitEnter()
		return
	}

	fmt.Print("\n  📋 Enter note number to copy (0 to cancel): ")
	var idx int
	fmt.Scanln(&idx)
	
	if idx == 0 {
		return
	}
	idx--

	if idx < 0 || idx >= len(validNotes) {
		fmt.Println("\n  [!] Invalid note number!")
		waitEnter()
		return
	}

	noteToCopy := validNotes[idx]

	cmd := exec.Command("powershell", "-Command", "Set-Clipboard", "-Value", noteToCopy)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	
	if err := cmd.Run(); err != nil {
		cmd2 := exec.Command("cmd", "/c", "clip")
		cmd2.Stdin = strings.NewReader(noteToCopy)
		cmd2.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		
		if err := cmd2.Run(); err != nil {
			fmt.Println("\n  ❌ ERROR: Failed to copy to clipboard!")
			waitEnter()
			return
		}
	}

	fmt.Println("\n  ✅ Note copied to clipboard!")
	waitEnter()
}

func waitEnter() {
	fmt.Println()
	fmt.Print("  Press Enter to continue...")
	consoleReader.ReadString('\n')
}
