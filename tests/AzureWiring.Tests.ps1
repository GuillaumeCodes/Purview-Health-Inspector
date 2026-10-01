BeforeAll {
    . (Join-Path $PSScriptRoot '..\Invoke-PurviewAdvisor.ps1')

    function Get-MgContext {
        [CmdletBinding()]
        param()
        throw 'Unexpected live Graph context read in a test.'
    }

    function Export-ContentExplorerData {
        [CmdletBinding()]
        param([string]$TagType, [string]$TagName, [int]$PageSize)
        throw 'Unexpected live Content Explorer read in a test.'
    }

    function Find-Module {
        [CmdletBinding()]
        param([string]$Name, [string]$Repository)
        throw 'Unexpected live Gallery query in a test.'
    }

    function Install-Module {
        [CmdletBinding(SupportsShouldProcess)]
        param(
            [string]$Name, [string]$Scope, [string]$Repository, [version]$RequiredVersion,
            [switch]$Force, [switch]$AllowClobber
        )
        throw 'Unexpected module installation in a test.'
    }
}

Describe 'Azure identity follows the existing tenant safeguards' {
    BeforeEach {
        $script:GraphSeparate = $false
        $script:ExpectedTenantId = ''
        $script:AzureSession = [pscustomobject]@{
            Connected = $true
            TenantId = '11111111-1111-1111-1111-111111111111'
            SubscriptionId = '22222222-2222-2222-2222-222222222222'
            AccountId = 'operator@example.test'
        }
        Mock Test-PurviewCommand { $false }
        Mock Get-PurviewExchangeConnection {
            [pscustomobject]@{ TenantID = '11111111-1111-1111-1111-111111111111' }
        }
    }

    It 'accepts Azure and Microsoft 365 in the same tenant' {
        (Get-PurviewSessionTenantState).Valid | Should -BeTrue
    }

    It 'rejects cross-tenant Azure and Microsoft 365 sessions' {
        $script:AzureSession.TenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        (Get-PurviewSessionTenantState).Valid | Should -BeFalse
        { Assert-PurviewSessionTenant } | Should -Throw '*different tenants*'
    }

    It 'does not treat a failed Azure sign-in as another connected tenant' {
        $script:AzureSession = [pscustomobject]@{ Connected = $false; Error = 'Authentication cancelled.' }
        (Get-PurviewSessionTenantState).Valid | Should -BeTrue
    }

    It 'retains authenticated subscriptionless identity for tenant verification without listing Azure' {
        $script:AzureSession.Connected = $false
        $script:AzureSession | Add-Member -NotePropertyName NoSubscriptions -NotePropertyValue $true
        Mock Test-PurviewConnected { $true }
        (Get-PurviewSessionTenantState).Valid | Should -BeTrue
        (Get-PurviewTenantIdentity).tenantId | Should -Be '11111111-1111-1111-1111-111111111111'
        (Get-PurviewSignInContext).Service | Should -Not -Contain 'Azure'
        $script:AzureSession.TenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        { Assert-PurviewSessionTenant } | Should -Throw '*different tenants*'
    }

    It 'includes a verified Azure session in the existing signed-in service list' {
        Mock Test-PurviewConnected { $false }
        $context = Get-PurviewSignInContext
        $context.Service | Should -Contain 'Azure'
        $context.Account | Should -Be 'operator@example.test'
    }

    It 'uses the verified Azure identity for an Azure-only snapshot header' {
        $tenant = Get-PurviewTenantIdentity
        $tenant.tenantId | Should -Be '11111111-1111-1111-1111-111111111111'
    }

    It 'uses collected Azure identity when SkipConnect did not run a sign-in worker' {
        $script:AzureSession = $null
        $collector = [pscustomobject]@{
            collector = 'SentinelPurviewIntegration'
            status = 'Success'
            data = @{ TenantId = '11111111-1111-1111-1111-111111111111'; AccountId = 'operator@example.test' }
        }
        $tenant = Get-PurviewTenantIdentity -CollectorResult @($collector)
        $tenant.tenantId | Should -Be '11111111-1111-1111-1111-111111111111'
    }
}

Describe 'Azure worker failures use ordinary collector results' {
    BeforeEach {
        $script:IsSentinelWorker = $false
        $script:AzureSession = $null
        $script:AzureSessionContextPath = ''
        $script:ExpectedTenantId = '11111111-1111-1111-1111-111111111111'
        $script:TempArtifact = @()
        $script:WorkerMode = 'Failure'
        $script:EvidenceTenant = $script:ExpectedTenantId
        Mock Get-PurviewPowerShell7Path { 'fixture-pwsh.exe' }
        Mock Start-Process {
            param($ArgumentList, $RedirectStandardError)
            $outputPath = $ArgumentList[[array]::IndexOf($ArgumentList, '-SentinelOutputPath') + 1].Trim('"')
            if ($script:WorkerMode -eq 'Failure') {
                'The required Azure module does not exist.' | Set-Content -LiteralPath $RedirectStandardError
            }
            elseif ($script:WorkerMode -eq 'Malformed') {
                '{' | Set-Content -LiteralPath $outputPath
            }
            elseif ($script:WorkerMode -eq 'Success') {
                @{
                    collector = 'SentinelPurviewIntegration'
                    status = 'Success'
                    data = @{ TenantId = $script:EvidenceTenant; Results = @() }
                    errors = @()
                    limitations = @()
                } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $outputPath
            }
            $process = [pscustomobject]@{
                ExitCode = if ($script:WorkerMode -eq 'Failure') { 1 } else { 0 }
                Handle = 1
                HasExited = $true
            }
            $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { }
            $process | Add-Member -MemberType ScriptMethod -Name Refresh -Value { }
            return $process
        }
    }

    It 'does not turn an Azure module-not-found failure into legacy empty Success' {
        $result = Get-PurviewSentinelIntegrationData
        $result.status | Should -Be 'Failed'
        $result.errors[0].message | Should -Match 'does not exist'
    }

    It 'preserves the absence-like mapping used by existing Microsoft 365 collectors' {
        $result = Invoke-PurviewCollector -Collector 'ExistingCollector' -SolutionArea 'Audit' `
            -Interface 'Fixture' -Kind 'MicrosoftGraph' -RequiredCommand @() -Collect { throw 'The object does not exist.' }
        $result.status | Should -Be 'Success'
    }

    It 'returns a failed collector rather than aborting the assessment: <Mode>' -TestCases @(
        @{ Mode = 'Malformed' }
        @{ Mode = 'Missing' }
    ) {
        param($Mode)
        $script:WorkerMode = $Mode
        (Get-PurviewSentinelIntegrationData).status | Should -Be 'Failed'
    }

    It 'does not collect through a stale default after the user cancels sign-in' {
        $script:AzureSession = [pscustomobject]@{ Connected = $false; Error = 'Authentication cancelled.' }
        (Get-PurviewSentinelIntegrationData).status | Should -Be 'NotConnected'
        Should -Invoke Start-Process -Times 0 -Exactly
    }

    It 'persists a confirmed exclusion without launching the Sentinel worker' {
        $script:AzureSession = [pscustomobject]@{
            Connected = $false
            NoSubscriptions = $true
            TenantId = $script:ExpectedTenantId
            AccountId = 'operator@example.test'
        }
        $result = Get-PurviewSentinelIntegrationData
        $result.status | Should -Be 'NotApplicable'
        $result.data.NoSubscriptions | Should -BeTrue
        $result.errors.Count | Should -Be 0
        $result.limitations.Count | Should -Be 0
        Should -Invoke Start-Process -Times 0 -Exactly
    }

    It 'passes the explicit context and tenant to the noninteractive collector' {
        $script:WorkerMode = 'Success'
        $script:AzureSessionContextPath = Join-Path $TestDrive 'context with spaces.json'
        (Get-PurviewSentinelIntegrationData).status | Should -Be 'Success'
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter {
            $ArgumentList -contains '-NonInteractive' -and $ArgumentList -contains '-AzureContextPath' -and
            $ArgumentList -contains '-AzureTenantId' -and $ArgumentList -contains '11111111-1111-1111-1111-111111111111'
        }
    }

    It 'refuses a worker result from another tenant' {
        $script:WorkerMode = 'Success'
        $script:EvidenceTenant = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        $result = Get-PurviewSentinelIntegrationData
        $result.status | Should -Be 'Failed'
        $result.errors[0].message | Should -Match 'different or unverified tenant'
    }
}

Describe 'Subscriptionless snapshot collection' {
    BeforeEach {
        $script:IsSentinelWorker = $false
        $script:AzureSession = [pscustomobject]@{
            Connected = $false
            NoSubscriptions = $true
            TenantId = '11111111-1111-1111-1111-111111111111'
            AccountId = 'operator@example.test'
        }
        Mock Test-PurviewCommand { $false }
        Mock Get-PurviewCloudAppConnectorData {
            [pscustomobject]@{ collector = 'CloudAppConnector'; status = 'Success'; data = @{} }
        }
        Mock Get-PurviewDataSecurityTelemetryData {
            [pscustomobject]@{ collector = 'DataSecurityTelemetry'; status = 'Success'; data = @{} }
        }
        Mock Get-PurviewProtectedFilesConsentData {
            [pscustomobject]@{ collector = 'ProtectedFilesConsent'; status = 'Success'; data = @{} }
        }
        Mock Write-PurviewStep { }
        Mock Write-PurviewStepResult { }
        Mock Start-Process { throw 'An excluded workload must not start a worker.' }
    }

    It 'skips the Azure worker and progress row while retaining all Microsoft 365 posture checks' {
        $snapshot = Get-PurviewTenantSnapshot -SolutionArea PostureValidation
        $snapshot.collectorResults.Count | Should -Be 4
        @($snapshot.collectorResults | Where-Object status -eq 'Success').Count | Should -Be 3
        ($snapshot.collectorResults | Where-Object collector -eq 'SentinelPurviewIntegration').status | Should -Be 'NotApplicable'
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Get-PurviewCloudAppConnectorData -Times 1 -Exactly
        Should -Invoke Get-PurviewDataSecurityTelemetryData -Times 1 -Exactly
        Should -Invoke Get-PurviewProtectedFilesConsentData -Times 1 -Exactly
        Should -Invoke Write-PurviewStep -Times 0 -Exactly -ParameterFilter { $Name -eq 'SentinelPurviewIntegration' }
        Should -Invoke Write-PurviewStep -Times 3 -Exactly
        Should -Invoke Write-PurviewStepResult -Times 3 -Exactly -ParameterFilter { $Status -eq 'Success' }
        $script:StepIndex | Should -Be 3
        $script:StepTotal | Should -Be 3
    }
}

Describe 'Prerequisite and cleanup consistency' {
    It 'keeps both Azure modules out of the Microsoft 365 process' {
        Mock Get-Module {
            [pscustomobject]@{ Name = 'FixtureModule'; Version = [version]'99.0.0'; Path = 'fixture.psd1' }
        } -ParameterFilter {
            $ListAvailable -and $Name -in 'Az.Accounts', 'Az.Resources', 'ExchangeOnlineManagement',
                'Microsoft.Graph.Authentication', 'Microsoft.Online.SharePoint.PowerShell'
        }
        Mock Import-Module { }
        Mock Import-PurviewSharePointModule { }
        Mock Get-Command { $null }
        $modules = @(Install-PurviewPrerequisite -SkipInstall)
        @($modules | Where-Object { $_.Service -eq 'Azure' -and $_.State -eq 'Present' }).Count | Should -Be 2
        Should -Invoke Import-Module -Times 0 -Exactly -ParameterFilter { $Name -in 'Az.Accounts', 'Az.Resources' }
        Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'Microsoft.Graph.Authentication' }
        Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
    }

    It 'stops owned workers and disconnects before deleting their context file' {
        $contextPath = Join-Path $TestDrive 'owned-context.json'
        '{}' | Set-Content -LiteralPath $contextPath
        $script:AzureSignInProcess = [pscustomobject]@{ Id = 999991; HasExited = $false }
        $script:SentinelProcess = [pscustomobject]@{ Id = 999992; HasExited = $false }
        $script:TempArtifact = @($contextPath)
        $script:AzureSessionContextPath = $contextPath
        Mock Stop-Process { }
        Mock Disconnect-PurviewSession {
            Test-Path -LiteralPath $script:AzureSessionContextPath | Should -BeTrue
        }
        Clear-PurviewRunState
        Should -Invoke Stop-Process -Times 1 -Exactly -ParameterFilter { $Id -eq 999991 }
        Should -Invoke Stop-Process -Times 1 -Exactly -ParameterFilter { $Id -eq 999992 }
        Test-Path -LiteralPath $contextPath | Should -BeFalse
    }
}

Describe 'Actionable collector access diagnostics' {
    BeforeEach {
        $script:GraphSeparate = $false
        $script:ExpectedTenantId = ''
        $script:GrantedGraphScope = @($script:GraphScope)
        $script:ReadReached = $false
        Mock Test-PurviewCommand { $true }
        Mock Get-MgContext {
            [pscustomobject]@{
                TenantId = '11111111-1111-1111-1111-111111111111'
                AuthType = 'Delegated'
                Scopes = $script:GrantedGraphScope
            }
        }
        Mock Start-Sleep { throw 'Access failures must not be retried.' }
    }

    It 'names an unavailable delegated permission and skips only that read: <Permission>' -TestCases @(
        @{ Permission = 'LicenseAssignment.Read.All'; Collector = 'Licensing'; Interface = 'GET /subscribedSkus' }
        @{ Permission = 'GroupSettings.Read.All'; Collector = 'ContainerLabel'; Interface = 'GET /groupSettings' }
        @{ Permission = 'Application.Read.All'; Collector = 'ProtectedFilesConsent'; Interface = 'GET /servicePrincipals' }
        @{ Permission = 'ThreatHunting.Read.All'; Collector = 'InsiderRiskSharing'; Interface = 'POST /security/runHuntingQuery' }
    ) {
        param($Permission, $Collector, $Interface)
        $script:GrantedGraphScope = @('User.Read')
        Test-PurviewConnected -Service Graph | Should -BeTrue
        $result = Invoke-PurviewCollector -Collector $Collector -SolutionArea Fixture `
            -Interface $Interface -Kind MicrosoftGraph -RequiredCommand @() -Collect {
            $script:ReadReached = $true
            [pscustomobject]@{ Count = 1 }
        }
        $result.status | Should -Be 'NotPermitted'
        $result.errors[0].missingPermissions | Should -Contain $Permission
        $result.errors[0].message | Should -Match ([regex]::Escape($Permission))
        $result.errors[0].guidance | Should -Match 'consent'
        $script:ReadReached | Should -BeFalse
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }

    It 'accepts a documented higher permission instead of claiming the read scope is missing: <Scope>' -TestCases @(
        @{ Scope = 'Directory.Read.All'; Collector = 'Licensing'; Interface = 'GET /subscribedSkus' }
        @{ Scope = 'Directory.Read.All'; Collector = 'ContainerLabel'; Interface = 'GET /groupSettings' }
        @{ Scope = 'Directory.Read.All'; Collector = 'ProtectedFilesConsent'; Interface = 'GET /servicePrincipals' }
        @{ Scope = 'ThreatHunting.ReadWrite.All'; Collector = 'EndpointDeviceHealth'; Interface = 'POST /security/runHuntingQuery' }
    ) {
        param($Scope, $Collector, $Interface)
        $script:GrantedGraphScope = @('User.Read', $Scope)
        $result = Invoke-PurviewCollector -Collector $Collector -SolutionArea Fixture `
            -Interface $Interface -Kind MicrosoftGraph -RequiredCommand @() -Collect {
            $script:ReadReached = $true
            [pscustomobject]@{ Count = 1 }
        }
        $result.status | Should -Be 'Success'
        $result.errors.Count | Should -Be 0
        $script:ReadReached | Should -BeTrue
    }

    It 'keeps structured access denials ahead of retry and absence fallbacks: <Signal>' -TestCases @(
        @{ Signal = 'HTTP status' }
        @{ Signal = 'Graph error details' }
    ) {
        param($Signal)
        $failure = [System.InvalidOperationException]::new('The resource does not exist. Try again. Bearer fixture-secret')
        $script:AccessFailure = [System.Management.Automation.ErrorRecord]::new(
            $failure, 'FixtureFailure', [System.Management.Automation.ErrorCategory]::NotSpecified, $null)
        if ($Signal -eq 'HTTP status') { $failure.Data['HttpStatusCode'] = 403 }
        else {
            $script:AccessFailure.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(
                '{"error":{"code":"Authorization_RequestDenied","message":"Access to this resource was denied."}}')
        }
        $result = Invoke-PurviewCollector -Collector InsiderRiskSharing -SolutionArea InsiderRisk `
            -Interface 'POST /security/runHuntingQuery' -Kind MicrosoftGraph -RequiredCommand @() `
            -AbsenceMeans 'The read was unavailable.' -Collect { throw $script:AccessFailure }
        $result.status | Should -Be 'NotPermitted'
        $result.errors[0].guidance | Should -Match 'Security Reader'
        $result.errors[0].guidance | Should -Match 'Insider Risk Management Analysts'
        $result.errors[0].missingPermissions.Count | Should -Be 0
        $result.errors[0].message | Should -Match 'resource does not exist'
        ($result | ConvertTo-Json -Depth 20) | Should -Not -Match 'fixture-secret'
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }

    It 'suggests Exchange RBAC for an unavailable cmdlet in a live Exchange session without asserting a missing role' {
        Mock Test-PurviewCommand { $false } -ParameterFilter { $Name -eq 'Get-RetentionPolicy' }
        Mock Test-PurviewConnected { $true } -ParameterFilter { $Service -eq 'ExchangeOnline' }
        $result = Invoke-PurviewCollector -Collector LegacyRetention -SolutionArea DataLifecycleManagement `
            -Interface 'Get-RetentionPolicy' -Kind ExchangeOnlinePowerShell -RequiredCommand Get-RetentionPolicy `
            -Collect { throw 'An unavailable read must not run.' }
        $result.status | Should -Be 'NotPermitted'
        $result.errors[0].guidance | Should -Match 'View-Only Organization Management'
        $result.errors[0].missingPermissions.Count | Should -Be 0
        $result.errors[0].message | Should -Match 'does not establish a missing role|cause is not established'
    }

    It 'retains successful Content Explorer counts and reports the permission behind a denied tag' {
        Mock Export-ContentExplorerData { [pscustomobject]@{ TotalCount = 12 } }
        Mock Export-ContentExplorerData { throw 'Forbidden: this tag is not authorized.' } -ParameterFilter { $TagName -eq 'Denied' }
        $tags = @('Allowed', 'Denied') | ForEach-Object {
            [pscustomobject]@{ Type = 'SensitiveInformationType'; Name = $_; UniqueName = $_ }
        }
        $result = Get-PurviewClassificationCoverageData -Tag $tags
        $result.status | Should -Be 'PartialSuccess'
        $result.data.Tags[0].TotalCount | Should -Be 12
        $result.errors.Count | Should -Be 1
        $result.errors[0].guidance | Should -Match 'Content Explorer List Viewer'
        $result.errors[0].message | Should -Match 'this tag is not authorized'
        $result.errors[0].missingPermissions.Count | Should -Be 0
    }

    It 'does not infer delegated permissions from an unverifiable context: <Case>' -TestCases @(
        @{ Case = 'empty scopes' }
        @{ Case = 'app-only context' }
        @{ Case = 'separate Graph process' }
    ) {
        param($Case)
        switch ($Case) {
            'empty scopes' { $script:GrantedGraphScope = @() }
            'app-only context' {
                Mock Get-MgContext { [pscustomobject]@{ AuthType = 'AppOnly'; Scopes = @('User.Read') } }
            }
            'separate Graph process' {
                $script:GrantedGraphScope = @('User.Read')
                $script:GraphSeparate = $true
            }
        }
        $result = Invoke-PurviewCollector -Collector Licensing -SolutionArea Licensing -Interface 'GET /subscribedSkus' `
            -Kind MicrosoftGraph -RequiredCommand @() -Collect { [pscustomobject]@{ Count = 1 } }
        $result.status | Should -Be 'Success'
        $result.errors.Count | Should -Be 0
    }

    It 'reports a rejected token as a connection gap rather than suggesting an additional role' {
        $script:TokenFailure = [System.InvalidOperationException]::new('The current token could not be accepted.')
        $script:TokenFailure.Data['HttpStatusCode'] = 401
        $result = Invoke-PurviewCollector -Collector EndpointDeviceHealth -SolutionArea EndpointDlp `
            -Interface 'POST /security/runHuntingQuery' -Kind MicrosoftGraph -RequiredCommand @() `
            -Collect { throw $script:TokenFailure }
        $result.status | Should -Be 'NotConnected'
        $result.errors[0].guidance | Should -Match 'Reconnect'
        $result.errors[0].guidance | Should -Not -Match 'Suggested.*Reader'
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }

    It 'does not invent permission guidance for an unrelated collector failure' {
        $result = Invoke-PurviewCollector -Collector Fixture -SolutionArea Audit -Interface Fixture `
            -Kind MicrosoftGraph -RequiredCommand @() -Collect { throw 'Invalid response schema.' }
        $result.status | Should -Be 'Failed'
        $result.errors[0].category | Should -Be 'Unexpected'
        Test-PurviewProperty -InputObject $result.errors[0] -Name guidance | Should -BeFalse
    }

    It 'keeps an unexpected optional-read failure visible and redacted' {
        $result = Invoke-PurviewCollector -Collector InsiderRiskSharing -SolutionArea InsiderRisk `
            -Interface 'POST /security/runHuntingQuery' -Kind MicrosoftGraph -RequiredCommand @() `
            -AbsenceMeans 'Optional activity could not be read.' `
            -Collect { throw [System.FormatException]::new('Malformed optional payload. Bearer fixture-secret') }
        $result.status | Should -Be 'Failed'
        $result.errors.Count | Should -Be 1
        $result.errors[0].category | Should -Be 'Unexpected'
        $result.errors[0].message | Should -Match 'Malformed optional payload'
        ($result.limitations -join ' ') | Should -Match 'Optional activity could not be read'
        ($result | ConvertTo-Json -Depth 20) | Should -Not -Match 'fixture-secret'
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }

    It 'retains a successful optional read unchanged' {
        $result = Invoke-PurviewCollector -Collector InsiderRiskSharing -SolutionArea InsiderRisk `
            -Interface 'POST /security/runHuntingQuery' -Kind MicrosoftGraph -RequiredCommand @() `
            -AbsenceMeans 'Optional activity could not be read.' -Collect { [pscustomobject]@{ Count = 7 } }
        $result.status | Should -Be 'Success'
        $result.data.Count | Should -Be 7
        $result.errors.Count | Should -Be 0
    }
}

Describe 'Container label evidence completeness' {
    BeforeEach {
        $script:GraphSeparate = $false
        $script:ReturnedGroupSettings = @()
        Mock Test-PurviewCommand { $true }
        Mock Get-MgContext { [pscustomobject]@{ AuthType = 'Delegated'; Scopes = @('GroupSettings.Read.All') } }
        Mock Invoke-PurviewGraphGet { $script:ReturnedGroupSettings }
    }

    It 'retains the documented disabled default when no tenant setting exists' {
        $result = Get-PurviewContainerLabelData
        $result.status | Should -Be 'Success'
        $result.data.Settings[0].Enabled | Should -BeFalse
        $result.data.Settings[0].Detail | Should -Match 'No Group.Unified directory setting'
    }

    It 'retains an explicitly returned <Value> value' -TestCases @(
        @{ Value = 'true'; Expected = $true }
        @{ Value = 'false'; Expected = $false }
    ) {
        param($Value, $Expected)
        $script:ReturnedGroupSettings = @(@{
                displayName = 'Group.Unified'
                values = @(@{ name = 'EnableMIPLabels'; value = $Value })
            })
        $result = Get-PurviewContainerLabelData
        $result.status | Should -Be 'Success'
        $result.data.Settings[0].Enabled | Should -Be $Expected
    }

    It 'does not report an incomplete <Case> setting as disabled' -TestCases @(
        @{ Case = 'missing values'; Setting = @{ displayName = 'Group.Unified' } }
        @{ Case = 'null values'; Setting = @{ displayName = 'Group.Unified'; values = $null } }
        @{ Case = 'empty values'; Setting = @{ displayName = 'Group.Unified'; values = @() } }
        @{ Case = 'malformed values'; Setting = @{ displayName = 'Group.Unified'; values = @('unexpected') } }
    ) {
        param($Case, $Setting)
        $script:ReturnedGroupSettings = @($Setting)
        $result = Get-PurviewContainerLabelData
        $result.status | Should -Be 'PartialSuccess'
        $result.data.Settings.Count | Should -Be 0
        $result.propertiesNotReturned | Should -Contain 'Enabled'
        $row = Get-PurviewPrerequisiteState -Snapshot ([pscustomobject]@{ collectorResults = @($result) }) -Finding @() |
            Where-Object Name -eq 'Container labels for groups, Teams and sites'
        $row.State | Should -Be 'Not read'
    }

    It 'does not let one valid setting hide an incomplete duplicate' {
        $script:ReturnedGroupSettings = @(
            @{ displayName = 'Group.Unified'; values = @(@{ name = 'EnableMIPLabels'; value = 'true' }) }
            @{ displayName = 'Group.Unified' }
        )
        (Get-PurviewContainerLabelData).status | Should -Be 'PartialSuccess'
    }

    It 'preserves defaults for an omitted option in an otherwise returned setting' {
        $script:ReturnedGroupSettings = @(@{
                displayName = 'Group.Unified'
                values = @(@{ name = 'AllowToAddGuests'; value = 'true' })
            })
        $result = Get-PurviewContainerLabelData
        $result.status | Should -Be 'Success'
        $result.data.Settings[0].Enabled | Should -BeFalse
        $result.data.Settings[0].Detail | Should -Match 'did not override EnableMIPLabels'
    }
}

Describe 'Exchange runtime minimums' {
    It 'checks module <ModuleVersion> against PowerShell <PowerShellVersion>' -TestCases @(
        @{ ModuleVersion = '3.10.0'; PowerShellVersion = '7.4.20'; Expected = $false }
        @{ ModuleVersion = '3.10.0'; PowerShellVersion = '7.6.0'; Expected = $true }
        @{ ModuleVersion = '3.9.2'; PowerShellVersion = '7.2.24'; Expected = $false }
        @{ ModuleVersion = '3.9.2'; PowerShellVersion = '7.4.20'; Expected = $true }
        @{ ModuleVersion = '3.4.0'; PowerShellVersion = '7.0.6'; Expected = $false }
        @{ ModuleVersion = '3.4.0'; PowerShellVersion = '7.2.24'; Expected = $true }
        @{ ModuleVersion = '3.10.0'; PowerShellVersion = '5.1'; Expected = $true }
    ) {
        param($ModuleVersion, $PowerShellVersion, $Expected)
        $result = Test-PurviewExchangeRuntime -ModuleVersion $ModuleVersion -PowerShellVersion $PowerShellVersion
        $result.Supported | Should -Be $Expected
        if (-not $Expected) {
            $result.Detail | Should -Match ([regex]::Escape($ModuleVersion))
            $result.Detail | Should -Match ([regex]::Escape([string]$result.MinimumVersion))
        }
    }
}

Describe 'Exchange prerequisite compatibility safeguards' {
    BeforeAll {
        $script:ExchangeRuntimeImplementation = ${function:Test-PurviewExchangeRuntime}
    }

    BeforeEach {
        $script:InstalledExchangeVersion = [version]'3.9.2'
        $script:AdditionalExchangeVersion = @()
        $script:LatestExchangeVersion = [version]'3.10.0'
        $script:SimulatedPowerShellVersion = [version]'7.4.20'
        $script:ExchangeWasLoaded = $false
        Mock Get-PurviewRequiredModule {
            [pscustomobject]@{
                Name = 'ExchangeOnlineManagement'; Service = 'Exchange Online and Security & Compliance'
                Connect = 'Connect-IPPSSession; Connect-ExchangeOnline'
                WindowsOnly = $false; NeedsWindowsPowerShell = $false; MinimumVersion = ''
            }
        }
        Mock Get-Module {
            foreach ($version in @($script:InstalledExchangeVersion) + @($script:AdditionalExchangeVersion)) {
                if ($null -ne $version) {
                    [pscustomobject]@{ Name = 'ExchangeOnlineManagement'; Version = $version }
                }
            }
        } -ParameterFilter { $ListAvailable -and $Name -eq 'ExchangeOnlineManagement' }
        Mock Get-Module {
            if ($script:ExchangeWasLoaded) {
                [pscustomobject]@{ Name = 'ExchangeOnlineManagement'; Version = $script:InstalledExchangeVersion }
            }
        } -ParameterFilter { -not $ListAvailable -and $Name -eq 'ExchangeOnlineManagement' }
        Mock Assert-PurviewGalleryRepository { }
        Mock Test-PurviewCanPrompt { $true }
        Mock Read-Host { 'y' }
        Mock Write-Line { }
        Mock Import-Module { }
        Mock Find-Module { [pscustomobject]@{ Version = $script:LatestExchangeVersion } }
        Mock Install-Module {
            param($RequiredVersion)
            $script:InstalledExchangeVersion = [version]$RequiredVersion
        }
        Mock Test-PurviewExchangeRuntime {
            param($ModuleVersion)
            & $script:ExchangeRuntimeImplementation -ModuleVersion $ModuleVersion -PowerShellVersion $script:SimulatedPowerShellVersion
        }
    }

    It 'keeps a working module instead of offering an incompatible update' {
        $result = @(Install-PurviewPrerequisite -AllowPrompt)[0]
        $result.State | Should -Be 'Loaded'
        $result.Version | Should -Be '3.9.2'
        $result.Detail | Should -Match 'keeping installed version 3.9.2'
        $result.Detail | Should -Match '7.6.0'
        Should -Invoke Read-Host -Times 0 -Exactly
        Should -Invoke Install-Module -Times 0 -Exactly
        Should -Invoke Import-Module -Times 1 -Exactly
    }

    It 'does not import an already installed incompatible module' {
        $script:InstalledExchangeVersion = [version]'3.10.0'
        $result = @(Install-PurviewPrerequisite -SkipInstall)[0]
        $result.State | Should -Be 'Failed'
        $result.Detail | Should -Match 'requires PowerShell 7.6.0'
        Should -Invoke Import-Module -Times 0 -Exactly
        Should -Invoke Install-Module -Times 0 -Exactly
    }

    It 'selects an installed compatible version when a newer incompatible version is beside it' {
        $script:AdditionalExchangeVersion = @([version]'3.10.0')
        $result = @(Install-PurviewPrerequisite -SkipInstall)[0]
        $result.State | Should -Be 'Loaded'
        $result.Version | Should -Be '3.9.2'
        Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $RequiredVersion -eq [version]'3.9.2' }
        Should -Invoke Install-Module -Times 0 -Exactly
    }

    It 'does not switch an already loaded working version without an approved update' {
        $script:AdditionalExchangeVersion = @([version]'3.10.0')
        $script:SimulatedPowerShellVersion = [version]'7.6.6'
        $script:ExchangeWasLoaded = $true
        $result = @(Install-PurviewPrerequisite -SkipInstall)[0]
        $result.State | Should -Be 'Loaded'
        $result.Version | Should -Be '3.9.2'
        Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $RequiredVersion -eq [version]'3.9.2' }
        Should -Invoke Install-Module -Times 0 -Exactly
    }

    It 'does not download an incompatible module after installation is approved' {
        $script:InstalledExchangeVersion = $null
        $result = @(Install-PurviewPrerequisite -AllowPrompt)[0]
        $result.State | Should -Be 'Failed'
        $result.Detail | Should -Match 'requires PowerShell 7.6.0'
        Should -Invoke Install-Module -Times 0 -Exactly
        Should -Invoke Import-Module -Times 0 -Exactly
    }

    It 'pins a compatible new installation to the version that was checked' {
        $script:InstalledExchangeVersion = $null
        $script:SimulatedPowerShellVersion = [version]'7.6.6'
        $result = @(Install-PurviewPrerequisite -AllowPrompt)[0]
        $result.State | Should -Be 'InstalledAndLoaded'
        Should -Invoke Install-Module -Times 1 -Exactly -ParameterFilter {
            $RequiredVersion -eq [version]'3.10.0' -and $Scope -eq 'CurrentUser' -and $Repository -eq 'PSGallery'
        }
    }

    It 'retains restart metadata when a compatible update replaces a loaded module' {
        $script:SimulatedPowerShellVersion = [version]'7.6.6'
        $script:ExchangeWasLoaded = $true
        $result = @(Install-PurviewPrerequisite -AllowPrompt)[0]
        $result.State | Should -Be 'Updated'
        $result.Version | Should -Be '3.10.0'
        $result.LoadedBeforeUpdate | Should -BeTrue
        Should -Invoke Install-Module -Times 1 -Exactly -ParameterFilter { $RequiredVersion -eq [version]'3.10.0' }
        Should -Invoke Import-Module -Times 0 -Exactly
    }

    It 'keeps the working module when a compatible update is declined' {
        $script:SimulatedPowerShellVersion = [version]'7.6.6'
        Mock Read-Host { 'n' }
        $result = @(Install-PurviewPrerequisite -AllowPrompt)[0]
        $result.State | Should -Be 'Loaded'
        $result.Version | Should -Be '3.9.2'
        Should -Invoke Install-Module -Times 0 -Exactly
    }
}

Describe 'Updated authentication-library restart decisions' {
    BeforeAll {
        $path = Join-Path $PSScriptRoot '..\Invoke-PurviewAdvisor.ps1'
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
        $assignment = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    $node.Left.Extent.Text -eq '$updatedModules'
            }, $true)
        $guard = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.IfStatementAst] -and
                    $node.Clauses[0].Item1.Extent.Text -like '$updatedModules.Count -gt 0*'
            }, $true)
        if ($null -eq $assignment -or $null -eq $guard) { throw 'The module restart decision could not be located.' }
        $script:RestartDecision = [scriptblock]::Create(
            "param(`$modules)`n$($assignment.Extent.Text)`n$($guard.Clauses[0].Item1.Extent.Text)")
    }

    BeforeEach {
        $script:PreviousRelaunchMarker = $env:PURVIEW_ADVISOR_MODULE_RELAUNCHED
        $env:PURVIEW_ADVISOR_MODULE_RELAUNCHED = $null
    }

    AfterEach {
        $env:PURVIEW_ADVISOR_MODULE_RELAUNCHED = $script:PreviousRelaunchMarker
    }

    It 'requests a fresh session for a previously loaded <State> update' -TestCases @(
        @{ State = 'Updated' }
        @{ State = 'UpdatedAndLoaded' }
    ) {
        param($State)
        & $script:RestartDecision -modules @([pscustomobject]@{ State = $State; LoadedBeforeUpdate = $true }) |
            Should -BeTrue
    }

    It 'does not restart for an unchanged or previously unloaded module: <State>' -TestCases @(
        @{ State = 'Loaded'; Loaded = $true }
        @{ State = 'UpdatedAndLoaded'; Loaded = $false }
    ) {
        param($State, $Loaded)
        & $script:RestartDecision -modules @([pscustomobject]@{ State = $State; LoadedBeforeUpdate = $Loaded }) |
            Should -BeFalse
    }

    It 'does not start a restart loop after relaunch' {
        $env:PURVIEW_ADVISOR_MODULE_RELAUNCHED = '1'
        & $script:RestartDecision -modules @([pscustomobject]@{ State = 'UpdatedAndLoaded'; LoadedBeforeUpdate = $true }) |
            Should -BeFalse
    }
}
