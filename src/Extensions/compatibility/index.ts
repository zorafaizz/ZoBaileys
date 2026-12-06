import {
	type AIRichResponseInput,
	buildAIRichResponseMessage,
	buildCarouselMessage,
	type BuilderPolicyOptions,
	buildNativeFlowButtonsMessage,
	type CarouselMessageInput,
	type NativeFlowMessageInput
} from '../messaging'

/**
 * Compatibility aliases delegating 1:1 to canonical ZoBaileys builders.
 */
export const buildInteractiveButtons = (input: NativeFlowMessageInput, policy?: BuilderPolicyOptions) =>
	buildNativeFlowButtonsMessage(input, policy)

export const buildSingleSelectList = (input: NativeFlowMessageInput, policy?: BuilderPolicyOptions) =>
	buildNativeFlowButtonsMessage(input, policy)

export const buildInteractiveCarousel = (input: CarouselMessageInput, policy?: BuilderPolicyOptions) =>
	buildCarouselMessage(input, policy)

export const buildRichResponse = (input: AIRichResponseInput, policy?: BuilderPolicyOptions) =>
	buildAIRichResponseMessage(input, policy)
