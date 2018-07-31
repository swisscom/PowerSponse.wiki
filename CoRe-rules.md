# CoRe rules

CoRe rules (from **Co**ntainment and **Re**mediation) should be the
[YARA](https://virustotal.github.io/yara/) or
[SIGMA](https://github.com/Neo23x0/sigma) equivalent but for targeted cleanup
of OS artifacts. YARA or SIGMA are used for pattern matching and detection 
when hunting for malware. But there is no definition language for containment 
and remediation of malware or OS artifacts in general.

CoRe should help incident responders to quickly create a
cleanup rule which then would be processed by PowerSponse for cleanup of all
the given indicators and artifacts defined within a rule.

The rules are used with the commands `Invoke-PowerSponse -Rule ...` or
`New-CleanupPackage -RuleFile ...` to execute every action defined within 
the rule.

The [Repository](https://github.com/swisscom/PowerSponse/blob/master/Repository.ps1) 
contains the available commands for using with `Invoke-PowerSponse` and for 
`New-CleanupPackage` and with each available parameter for each command.

## Usage

Use `Invoke-PowerSponse` or `New-CleanupPackage` to use a CoRe rule for cleanup.

``` powershell
Invoke-PowerSponse -Rule infection.json -ComputerName host ...
New-CleanupPackage -RuleFile infection.json -ComputerName host ...
```

## Example

Dridex creates some files, injects itself into explorer and adds a scheduled task. Taken from [Detecting and
removing Dridex](http://lpine.org/2016/06/detecting-removing-dridex/), the
steps for cleanup could be the following:

> 1. Kill explorer.exe process from memory, taskkill /f /im explorer.exe
> 2. Remove all tmp files from C:\users\username\data\locallow, del
>		%userprofile%\appdata\locallow\*.tmp. There could be more than one user on
> 	a PC and you’d better traverse through all users’ profile folders to check
> 	for Dridex files.
> 3. Remove Dridex task, schtasks /delete /tn “User_Feed_Synchronization-{Dridex-Random-Hex-GUID}” /f
> 4. Reboot the PC.

The corresponding CoRe rule looks like this - if you omit the action, then the
default action is used (e.g. kill for processes, disable for tasks, ...). See
[Repository](https://github.com/swisscom/PowerSponse/blob/master/Repository.ps1) for details.

``` json
{
	"PowerSponse": [
		{
			"id" : "12341234-1234-1234-1234-123412341234",
			"name" : "Dridex June 2016",
			"date" : "2016-06-01",
			"author" : "Mr. Evil",
			"description" : "Dridex cleanup rule.",
			"action" : [
				{
					"type" : "ProcessItem",
					"name" : "explorer.exe"
				},
				{
					"type" : "FileItem",
					"searchstring" : "%userprofile%\\appdata\\locallow\\*.tmp"
				},
				{
					"type" : "TaskItem",
					"searchstring" : "User_F.*_S.*-\\{.{8}-(.{4}-){3}.{12}\\}"
				},
				{
					"type" : "ProcessItem",
					"name" : "iexplore.exe"
				},
				{
					"type" : "ProcessItem",
					"name" : "firefox.exe"
				},
				{ 
					"type" : "ProcessItem",
					"name" : "chrome.exe"
				},
				{
					"type" : "ComputerItem",
					"action" : "reboot"
				}
			]
		}
	]
}
```

Now run `Invoke-PowerSponse` with the defined rule.

```
PS> Invoke-PowerSponse -ComputerName comp1, comp2 -Rule dridex-201606.json
```

## Rule definition

The CoRe rules are defined as XML or JSON files.

The basic structure is as follows:
1. Root element "PowerSponse"
1. **meta information** as child elements to the PowerSponse root element (id, name, author, ...)
1. Followed by a list of actions defined with the **type** field used to search for the
corresponding function in PowerSponse and the **parameters** which are passed
to that function.

You can define multiple actions per rule and also multiple rules per file.

### Example JSON

```
{
	"PowerSponse": [
		{
			"id" : "12341234-1234-1234-1234-123412341234",
			"name" : "my json rule",
			"author" : "Anton Putty",
			"description" : "Some description about this rule.",
			"action" : [
				{
					"type" : "ServiceItem",
					"name" : "my service name"
				},
				{
					"type" : "TaskItem",
					"searchstring" : "my task name"
				},
				{
					"type" : "TaskItem",
					"searchstring" : "my second task name"
				}
			]
		}
	]
}
```

### Example XML

```
<PowerSponse>
	<Rule>
		<name>Test-Rule</name>
		<author>Olivia Vim</author>
		<date>2017-01-14</date>
		<description>Again, your description here.</description>
		<links>https://you-super-references.here</links>
		<Action>
			<type>ServiceItem</type>
			<name>Bad Service Name</name>
		</Action>
		<action>
			<type>TaskItem</type>
			<searchstring>Evil task</searchstring>
		</action>
		<action>
			<type>ProcessItem</type>
			<Name>malicious task</Name>
		</action>
	</Rule>

	<Rule>
		<name>Second Rule</name>
		<author>Ms. PowerShell</author>
		<date>2017-01-14</date>
		<description>Again, your description here.</description>
		<Action>
			<type>ServiceItem</type>
			<name>Evil service</name>
		</Action>
		<action>
			<type>ProcessItem</type>
			<Name>malicious task</Name>
		</action>
	</Rule>
</PowerSponse>
```