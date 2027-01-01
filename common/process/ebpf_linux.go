//go:build with_ebpf && linux

package process

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
)

// FindProcessInfoByPID resolves process metadata without scanning socket file
// descriptors across procfs. The caller already established socket ownership.
func FindProcessInfoByPID(processID uint32, userID uint32, packageManager tun.PackageManager, level FindLevel) (*adapter.ConnectionOwner, error) {
	processInfo := &adapter.ConnectionOwner{
		ProcessID: processID,
		UserId:    int32(userID),
	}
	var err error
	if level >= FindLevelPath {
		var processPath string
		processPath, err = readProcessExe(int(processID))
		if err == nil {
			if filtered := filterProcessPaths([]string{processPath}); len(filtered) > 0 {
				processInfo.ProcessPath = filtered[0]
			}
		}
	}
	completeUserName(processInfo)
	completePackageNames(processInfo, packageManager)
	return processInfo, err
}
