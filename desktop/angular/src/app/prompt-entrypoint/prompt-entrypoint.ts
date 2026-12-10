import { CommonModule } from "@angular/common";
import { Component, OnInit, TrackByFunction, inject } from "@angular/core";
import { AppProfile, AppProfileService, PortapiService } from "@safing/portmaster-api";
import { combineLatest, forkJoin, map, of, switchMap } from "rxjs";
import { ConnectionPrompt, NotificationType, NotificationsService } from "../services";
import { SfngAppIconModule } from "../shared/app-icon";
import { getCurrentWindow } from '@tauri-apps/api/window';
import { CountryFlagModule } from "../shared/country-flag";

interface Prompt {
  prompts: ConnectionPrompt[];
  profile: AppProfile;
}

type RuleScope = 'domain-all' | 'domain-exact' | 'ip';
type RuleDuration = 'once' | '5m' | '1h' | 'session' | 'forever';

/** The rule options selected for one prompt. */
interface PromptChoice {
  scope: RuleScope;
  port: boolean;
  duration: RuleDuration;
}

const protocolNames: { [key: number]: string } = {
  1: 'ICMP',
  6: 'TCP',
  17: 'UDP',
  58: 'ICMPv6',
  132: 'SCTP',
};

@Component({
  standalone: true,
  selector: 'app-root',
  templateUrl: './prompt.html',
  imports: [
    CommonModule,
    SfngAppIconModule,
    CountryFlagModule
  ]
})
export class PromptEntryPointComponent implements OnInit {
  private readonly notificationService = inject(NotificationsService);
  private readonly portapi = inject(PortapiService);
  private readonly profileService = inject(AppProfileService);

  prompts: Prompt[] = [];

  trackPrompt: TrackByFunction<ConnectionPrompt> = (_, p) => p.EventID;
  trackProfile: TrackByFunction<Prompt> = (_, p) => p.profile._meta!.Key;

  ngOnInit(): void {

    this.notificationService
      .new$
      .pipe(
        map(notifs => {
          return notifs.filter(n => n.Type === NotificationType.Prompt && n.EventID.startsWith("filter:prompt"))
        }),
        switchMap(notifications => {
          const distictProfiles = new Map<string, ConnectionPrompt[]>();
          notifications.forEach(n => {
            const key = `${n.EventData!.Profile.Source}/${n.EventData!.Profile.ID}`
            const arr = distictProfiles.get(key) || [];
            arr.push(n);
            distictProfiles.set(key, arr);
          });

          if (distictProfiles.size === 0) {
            return of([]);
          }

          return combineLatest(Array.from(distictProfiles.entries()).map(([key, prompts]) => forkJoin({
            profile: this.profileService.getAppProfile(key),
            prompts: of(Array.from(prompts))
          })));
        })
      )
      .subscribe(result => {
        this.prompts = result;

        // show the prompt now since we're ready
        if (this.prompts.length) {
          getCurrentWindow()!.show();
        }
      })
  }

  /** Selected options per prompt, kept by EventID across list refreshes. */
  private readonly choices = new Map<string, PromptChoice>();

  /** The duration picked last, used as the default for new prompts. */
  private lastDuration: RuleDuration = 'once';

  hasDomain(prompt: ConnectionPrompt): boolean {
    return !prompt.EventData?.Inbound && !!prompt.EventData?.Entity?.Domain;
  }

  domainOf(prompt: ConnectionPrompt): string {
    return (prompt.EventData?.Entity?.Domain || '').replace(/\.$/, '');
  }

  protocolName(protocol: number): string {
    return protocolNames[protocol] || `protocol ${protocol}`;
  }

  choiceFor(prompt: ConnectionPrompt): PromptChoice {
    let choice = this.choices.get(prompt.EventID);
    if (!choice) {
      choice = {
        scope: this.hasDomain(prompt) ? 'domain-all' : 'ip',
        port: false,
        duration: this.lastDuration,
      };
      this.choices.set(prompt.EventID, choice);
    }
    return choice;
  }

  setDuration(prompt: ConnectionPrompt, duration: string) {
    const choice = this.choiceFor(prompt);
    choice.duration = duration as RuleDuration;
    this.lastDuration = choice.duration;
  }

  /** Sends a detailed answer: "rule;<allow|block>;<scope>;<port|any>;<duration>". */
  answer(prompt: ConnectionPrompt, verdict: 'allow' | 'block') {
    const choice = this.choiceFor(prompt);
    const action = `rule;${verdict};${choice.scope};${choice.port ? 'port' : 'any'};${choice.duration}`;
    this.choices.delete(prompt.EventID);
    this.selectAction(prompt, action);
  }

  selectAction(prompt: ConnectionPrompt, action: string) {
    prompt.SelectedActionID = action;

    this.portapi.update(prompt._meta!.Key, prompt)
      .subscribe();
  }
}
