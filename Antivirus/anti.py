import vt
from dotenv import find_dotenv, load_dotenv
import os
import hashlib
from pathlib import Path
import time

# Load API key
dotenv_path = find_dotenv()
load_dotenv(dotenv_path)
API_KEY = str(os.getenv("API_KEY"))
client = vt.Client(str(os.getenv("API_KEY")))


def Get_Path():
    while True:
        file_path = input("Please enter your file/folder path: ")
        file_path = file_path.strip(' "')
        if Path(file_path).exists():
            return Path(file_path)
        print("The path does not exist")


def Scan_File(file_path):
    #checks if the file is malicious with the documentation method
    
    with open(file_path, "rb") as f:
        analysis = client.scan_file(f, wait_for_completion=True)
    malicious_count = analysis.stats.get("malicious", 0)
    return malicious_count
    


def Scan_Folder(folder_path):
    
    results = {} #create a dictionary that will display each file and is it malicious 
    folder = Path(folder_path)
    
    
    all_files = [f for f in folder.rglob("*") if f.is_file()] #check with the rgglob method if the path is a file or a folder
    total_files = len(all_files)
    
    print(f"\nFound {total_files} files to scan")
    print("-" * 50)
    
    for i, file_path in enumerate(all_files, 1):
        print(f"Scanning ({i}/{total_files}): {file_path.name}")
        
        malicious_count = Scan_File(file_path)
        
        if malicious_count is not None:
            results[str(file_path)] = malicious_count
            if malicious_count > 0:
                print(f"    WARNING: {malicious_count} engines flagged as malicious!")
            else:
                print(f"   Clean")
        
        
        if i < total_files:
            time.sleep(10)  
    
    return results


def Display_Results(results):
    
    print("\n" + "=" * 50)
    print("SCAN RESULTS SUMMARY")
    print("=" * 50)
    
    clean_files = sum(1 for count in results.values() if count == 0)
    flagged_files = sum(1 for count in results.values() if count > 0)
    
    print(f"Total files scanned: {len(results)}")
    print(f"Clean files: {clean_files}")
    print(f"Flagged files: {flagged_files}")
    
    if flagged_files > 0:
        print("\n⚠️  FILES FLAGGED AS MALICIOUS:")
        print("-" * 50)
        for file_path, count in results.items():
            if count > 0:
                print(f"{file_path}: {count} engines")


if __name__ == "__main__":
    try:
        path = Get_Path()
        
        if path.is_file():
            print(f"\nScanning file: {path}")
            malicious_count = Scan_File(path)
            if malicious_count is not None:
                if malicious_count > 0:
                    print(f"⚠️  WARNING: {malicious_count} engines flagged as malicious!")
                else:
                    print("✓ File is clean")
        
        elif path.is_dir():
            print(f"\nScanning folder: {path}")
            results = Scan_Folder(path)
            Display_Results(results)
    
    except Exception as e:
        print(f"Error: {e}")
    finally:
        client.close()











Get_Path()



